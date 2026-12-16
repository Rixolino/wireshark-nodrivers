/* pktmondump.c
 * pktmondump is an extcap that turns a Windows pktmon ETL log into pcapng
 * using the pktmon command line tool that ships with Windows itself.
 *
 * No Npcap/WinPcap driver and no administrator privileges are needed for
 * the conversion: pktmon "etl2pcap" only reads an already recorded ETL
 * file.  This makes it possible to analyse captures on a machine where
 * the user cannot install a packet capture driver.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#define WS_LOG_DOMAIN "pktmondump"

#include <extcap/extcap-base.h>

#include <wsutil/cmdarg_err.h>
#include <wsutil/file_util.h>
#include <wsutil/filesystem.h>
#include <wsutil/ws_pipe.h>
#include <wsutil/wmem/wmem_strutl.h>
#include <wsutil/wslog.h>

#include <glib.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PKTMONDUMP_EXTCAP_INTERFACE "pktmondump"
#define PKTMONDUMP_VERSION_MAJOR "1"
#define PKTMONDUMP_VERSION_MINOR "0"
#define PKTMONDUMP_VERSION_RELEASE "0"

/* pktmon captures frames at the NDIS layer, so its pcapng output uses
 * LINKTYPE_ETHERNET. */
#define PKTMONDUMP_DLT 1

enum {
    EXTCAP_BASE_OPTIONS_ENUM,
    OPT_HELP,
    OPT_VERSION,
    OPT_ETLFILE,
    OPT_DROP_ONLY,
    OPT_COMPONENT_ID
};

static const struct ws_option longopts[] = {
    EXTCAP_BASE_OPTIONS,
    { "help",         ws_no_argument,       NULL, OPT_HELP },
    { "version",      ws_no_argument,       NULL, OPT_VERSION },
    { "etlfile",      ws_required_argument, NULL, OPT_ETLFILE },
    { "drop-only",    ws_no_argument,       NULL, OPT_DROP_ONLY },
    { "component-id", ws_required_argument, NULL, OPT_COMPONENT_ID },
    { 0, 0, 0, 0 }
};

static void
help(extcap_parameters *extcap_conf)
{
    extcap_help_print(extcap_conf);
}

static int
list_config(const char *interface)
{
    unsigned inc = 0;

    if (!interface) {
        ws_warning("No interface specified.");
        return EXIT_FAILURE;
    }

    if (g_strcmp0(interface, PKTMONDUMP_EXTCAP_INTERFACE)) {
        ws_warning("Interface must be %s", PKTMONDUMP_EXTCAP_INTERFACE);
        return EXIT_FAILURE;
    }

    printf("arg {number=%u}{call=--etlfile}{display=ETL file (pktmon capture)}"
        "{type=fileselect}{tooltip=An ETL file recorded with pktmon. No driver or administrator "
        "rights are needed to convert it to pcapng.}{required=true}{group=Capture}\n", inc++);
    printf("arg {number=%u}{call=--drop-only}{display=Dropped packets only}{type=boolflag}"
        "{default=false}{tooltip=Convert only packets that were dropped.}{group=Capture}\n", inc++);
    printf("arg {number=%u}{call=--component-id}{display=Component ID}{type=string}{default=}"
        "{tooltip=Optional pktmon component ID used to filter the ETL file.}{group=Capture}\n", inc++);

    extcap_config_debug(&inc);

    return EXIT_SUCCESS;
}

/*
 * Return the absolute path of the built-in pktmon tool.  Fall back to a
 * plain command name so that the normal PATH search is used if the
 * expected Windows directory does not contain it.
 */
static char *
find_pktmon(void)
{
    const char *systemroot = g_getenv("SystemRoot");

    if (systemroot != NULL) {
        char *path = g_build_filename(systemroot, "System32", "pktmon.exe", NULL);
        if (g_file_test(path, G_FILE_TEST_IS_REGULAR))
            return path;
        g_free(path);
    }
    return g_strdup("pktmon");
}

static char *
make_temp_pcapng_path(void)
{
    char *name = g_strdup_printf("wireshark-pktmondump-%08x%08x.pcapng",
        (unsigned)g_random_int(), (unsigned)g_random_int());
    char *path = g_build_filename(g_get_tmp_dir(), name, NULL);

    g_free(name);
    return path;
}

/*
 * Run "pktmon etl2pcap" to produce a pcapng file.  This is a pure file
 * conversion: unlike "pktmon start" it does not talk to the pktmon
 * driver and therefore does not require administrative privileges.
 */
static bool
convert_etl_to_pcapng(const char *etlfile, const char *outfile,
                      bool drop_only, const char *component_id,
                      char **err_msg)
{
    char *pktmon = find_pktmon();
    GPtrArray *args = g_ptr_array_new_with_free_func(g_free);
    char *output = NULL;
    bool ok;

    g_ptr_array_add(args, g_strdup("etl2pcap"));
    g_ptr_array_add(args, g_strdup(etlfile));
    g_ptr_array_add(args, g_strdup("--out"));
    g_ptr_array_add(args, g_strdup(outfile));
    if (drop_only)
        g_ptr_array_add(args, g_strdup("--drop-only"));
    if (component_id != NULL && *component_id != '\0') {
        g_ptr_array_add(args, g_strdup("--component-id"));
        g_ptr_array_add(args, g_strdup(component_id));
    }
    g_ptr_array_add(args, NULL);

    ok = ws_pipe_spawn_sync(NULL, pktmon, args->len - 1,
        (char **)args->pdata, &output);

    if (!ok) {
        if (err_msg != NULL) {
            if (output != NULL && *output != '\0')
                *err_msg = g_strdup_printf("pktmon etl2pcap failed: %s", output);
            else
                *err_msg = g_strdup("pktmon etl2pcap failed. Make sure that "
                    "pktmon.exe is available and that the ETL file is a valid "
                    "pktmon capture.");
        }
    }

    g_free(output);
    g_ptr_array_free(args, true);
    g_free(pktmon);
    return ok;
}

/*
 * Stream the generated pcapng file into the extcap fifo.  dumpcap reads
 * the fifo as a pcapng stream, so a byte-for-byte copy is sufficient.
 */
static bool
copy_pcapng_to_fifo(const char *infile, const char *fifo, char **err_msg)
{
    FILE *in = NULL;
    FILE *fp = NULL;
    bool ok = false;
    /* Heap buffer: 64 KiB on the stack would exceed -Wstack-usage. */
    uint8_t *buf = g_new(uint8_t, 65536);
    size_t nread;

    in = ws_fopen(infile, "rb");
    if (in == NULL) {
        if (err_msg != NULL)
            *err_msg = g_strdup_printf("Can't read converted capture: %s",
                g_strerror(errno));
        g_free(buf);
        return false;
    }

    if (g_strcmp0(fifo, "-") == 0)
        fp = stdout;
    else
        fp = ws_fopen(fifo, "wb");

    if (fp == NULL) {
        if (err_msg != NULL)
            *err_msg = g_strdup_printf("Can't open output fifo: %s",
                g_strerror(errno));
        goto done;
    }

    /* Stream the copy in chunks: a pktmon trace converted to
     * pcapng can be far larger than available memory. */
    while ((nread = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, nread, fp) != nread) {
            if (err_msg != NULL)
                *err_msg = g_strdup_printf("Can't write to output fifo: %s",
                    g_strerror(errno));
            goto done;
        }
    }
    if (ferror(in)) {
        if (err_msg != NULL)
            *err_msg = g_strdup_printf("Can't read converted capture: %s",
                g_strerror(errno));
        goto done;
    }

    fflush(fp);
    ok = true;

done:
    if (fp != NULL && fp != stdout)
        fclose(fp);
    fclose(in);
    g_free(buf);
    return ok;
}

int main(int argc, char *argv[])
{
    int ret = EXIT_FAILURE;
    int option_idx = 0;
    int result;
    char *err_msg = NULL;
    char *etlfile = NULL;
    char *component_id = NULL;
    char *pcapng_file = NULL;
    bool drop_only = false;
    extcap_parameters *extcap_conf = g_new0(extcap_parameters, 1);

    g_set_prgname(PKTMONDUMP_EXTCAP_INTERFACE);
    cmdarg_err_init(extcap_log_cmdarg_err, extcap_log_cmdarg_err);
    extcap_log_init(extcap_conf);

    err_msg = configuration_init(argv[0], "wireshark");
    if (err_msg != NULL) {
        ws_warning("Can't get pathname of directory containing the extcap program: %s.", err_msg);
        g_free(err_msg);
        err_msg = NULL;
    }

    extcap_base_set_util_info(extcap_conf, argv[0],
        PKTMONDUMP_VERSION_MAJOR, PKTMONDUMP_VERSION_MINOR,
        PKTMONDUMP_VERSION_RELEASE, NULL);
    extcap_base_register_interface(extcap_conf, PKTMONDUMP_EXTCAP_INTERFACE,
        "Windows pktmon ETL (no Npcap driver)", PKTMONDUMP_DLT, "Ethernet");

    char *help_header = ws_strdup_printf(
        " %s --extcap-interfaces\n"
        " %s --extcap-interface=%s --extcap-dlts\n"
        " %s --extcap-interface=%s --extcap-config\n"
        " %s --extcap-interface=%s --etlfile=CAPTURE.etl --fifo=FILENAME --capture\n",
        argv[0], argv[0], PKTMONDUMP_EXTCAP_INTERFACE, argv[0],
        PKTMONDUMP_EXTCAP_INTERFACE, argv[0], PKTMONDUMP_EXTCAP_INTERFACE);
    extcap_help_add_header(extcap_conf, help_header);
    g_free(help_header);

    extcap_help_add_option(extcap_conf, "--help", "print this help");
    extcap_help_add_option(extcap_conf, "--version", "print the version");
    extcap_help_add_option(extcap_conf, "--etlfile <file>", "pktmon ETL file to convert");
    extcap_help_add_option(extcap_conf, "--drop-only", "convert only dropped packets");
    extcap_help_add_option(extcap_conf, "--component-id <id>", "filter by pktmon component ID");

    if (argc == 1) {
        help(extcap_conf);
        ret = EXIT_SUCCESS;
        goto end;
    }

    while ((result = ws_getopt_long(argc, argv, ":", longopts, &option_idx)) != -1) {
        switch (result) {
        case OPT_VERSION:
            extcap_version_print(extcap_conf);
            ret = EXIT_SUCCESS;
            goto end;

        case OPT_HELP:
            help(extcap_conf);
            ret = EXIT_SUCCESS;
            goto end;

        case OPT_ETLFILE:
            g_free(etlfile);
            etlfile = g_strdup(ws_optarg);
            break;

        case OPT_DROP_ONLY:
            drop_only = true;
            break;

        case OPT_COMPONENT_ID:
            g_free(component_id);
            component_id = g_strdup(ws_optarg);
            break;

        case ':':
            ws_warning("Option '%s' requires an argument", argv[ws_optind - 1]);
            break;

        default:
            if (!extcap_base_parse_options(extcap_conf,
                    result - EXTCAP_OPT_LIST_INTERFACES, ws_optarg)) {
                ws_warning("Invalid option: %s", argv[ws_optind - 1]);
                goto end;
            }
            break;
        }
    }

    extcap_cmdline_debug(argv, argc);

    if (extcap_base_handle_interface(extcap_conf)) {
        ret = EXIT_SUCCESS;
        goto end;
    }

    if (extcap_conf->show_config) {
        ret = list_config(extcap_conf->interface);
        goto end;
    }

    /* No option in this extcap has sub-options, so there is nothing to
     * print for --extcap-config-option-name/--extcap-config-option-value. */
    if (extcap_conf->show_config_option) {
        ret = EXIT_SUCCESS;
        goto end;
    }

    if (extcap_conf->capture) {
        if (g_strcmp0(extcap_conf->interface, PKTMONDUMP_EXTCAP_INTERFACE)) {
            ws_warning("ERROR: invalid interface");
            goto end;
        }

        if (etlfile == NULL || *etlfile == '\0') {
            ws_warning("ERROR: select an ETL file recorded with pktmon.");
            goto end;
        }

        if (!g_file_test(etlfile, G_FILE_TEST_IS_REGULAR)) {
            ws_warning("ERROR: ETL file '%s' does not exist.", etlfile);
            goto end;
        }

        if (extcap_conf->fifo == NULL) {
            ws_warning("ERROR: no output fifo was specified.");
            goto end;
        }

        pcapng_file = make_temp_pcapng_path();

        if (!convert_etl_to_pcapng(etlfile, pcapng_file, drop_only,
                component_id, &err_msg)) {
            ws_warning("%s", err_msg ? err_msg : "pktmon conversion failed");
            goto end;
        }

        if (!copy_pcapng_to_fifo(pcapng_file, extcap_conf->fifo, &err_msg)) {
            ws_warning("%s", err_msg ? err_msg : "Can't write the converted capture");
            goto end;
        }

        ret = EXIT_SUCCESS;
    }

end:
    if (err_msg != NULL)
        g_free(err_msg);
    if (pcapng_file != NULL) {
        g_unlink(pcapng_file);
        g_free(pcapng_file);
    }
    g_free(etlfile);
    g_free(component_id);
    extcap_base_cleanup(&extcap_conf);

    return ret;
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 noexpandtab:
 * :indentSize=4:tabSize=8:noTabs=false:
 * :indentSize=8:tabSize=8:noTabs=true:
 */
