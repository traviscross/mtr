/*
    mtr  --  a network diagnostic tool
    Copyright (C) 1997,1998  Matt Kimball

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License version 2 as
    published by the Free Software Foundation.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

#include "config.h"

#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <strings.h>
#ifdef HAVE_ERROR_H
#include <error.h>
#else
#include "portability/error.h"
#endif
#ifdef HAVE_VALUES_H
#include <values.h>
#endif
#ifdef HAVE_SYS_LIMITS_H
#include <sys/limits.h>
#endif

#include <netinet/in.h>
#include <sys/socket.h>
#include <ctype.h>
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/time.h>

#include "mtr.h"
#include "mtr-curses.h"
#include "display.h"
#include "dns.h"
#include "report.h"
#include "net.h"
#include "asn.h"
#include "utils.h"

#ifdef HAVE_GETOPT
#include <getopt.h>
#else
#include "portability/getopt.h"
#endif

char *myname;

const struct fields data_fields[MAXFLD] = {
    /* key, Remark, Header, Format, Width, CallBackFunc */
    {' ', "<sp>: Space between fields", " ", " ", 1, &net_drop},
    {'L', "L: Loss Ratio", "Loss%", " %6.2f%%", 8, &net_loss},
    {'D', "D: Dropped Packets", "Drop", " %4d", 5, &net_drop},
    {'R', "R: Received Packets", "Rcv", " %5d", 6, &net_returned},
    {'S', "S: Sent Packets", "Snt", " %5d", 6, &net_xmit},
    {'N', "N: Newest RTT(ms)", "Last", " %5.1f", 6, &net_last},
    {'B', "B: Min/Best RTT(ms)", "Best", " %5.1f", 6, &net_best},
    {'A', "A: Average RTT(ms)", "Avg", " %5.1f", 6, &net_avg},
    {'W', "W: Max/Worst RTT(ms)", "Wrst", " %5.1f", 6, &net_worst},
    {'V', "V: Standard Deviation", "StDev", " %5.1f", 6, &net_stdev},
    {'G', "G: Geometric Mean", "Gmean", " %5.1f", 6, &net_gmean},
    {'J', "J: Current Jitter", "Jttr", " %4.1f", 5, &net_jitter},
    {'M', "M: Jitter Mean/Avg.", "Javg", " %4.1f", 5, &net_javg},
    {'X', "X: Worst Jitter", "Jmax", " %4.1f", 5, &net_jworst},
    {'I', "I: Interarrival Jitter", "Jint", " %4.1f", 5, &net_jinta},
    {'\0', NULL, NULL, NULL, 0, NULL}
};

typedef struct names {
    char *name;
    int remoteport;
    struct names *next;
} names_t;

static void __attribute__ ((__noreturn__)) usage(FILE * out)
{
    fputs("\nUsage:\n", out);
    fputs(" mtr [options] hostname[:port]\n", out);
    fputs("\n", out);
    fputs(" -F, --filename FILE              read hostname(s) from a file\n",
          out);
    fputs(" -4                               use IPv4 only\n", out);
#ifdef ENABLE_IPV6
    fputs(" -6                               use IPv6 only\n", out);
#endif
    fputs(" -u, --udp                        use UDP instead of ICMP echo\n", out);
    fputs(" -T, --tcp                        use TCP instead of ICMP echo\n", out);
    fputs(" -I, --interface NAME             use named network interface\n", out);
    fputs(" -a, --address ADDRESS            bind the outgoing socket to ADDRESS\n", out);
    fputs(" -f, --first-ttl NUMBER           set what TTL to start\n", out);
    fputs(" -m, --max-ttl NUMBER             maximum number of hops\n", out);
    fputs(" -D, --due-ttl NUMBER             set what TTL must be reached\n", out);
    fputs(" -U, --max-unknown NUMBER         maximum unknown host\n", out);
    fputs(" -E, --max-display-path NUMBER    maximum number of ECMP paths to display\n", out);
    fputs(" -P, --port PORT                  target port number for TCP, SCTP, or UDP\n", out);
    fputs(" -L, --localport LOCALPORT        source port number for UDP, first one for TCP/SCTP\n", out);
    fputs(" -s, --psize PACKETSIZE           set the packet size used for probing\n", out);
    fputs(" -B, --bitpattern NUMBER          set bit pattern to use in payload\n", out);
    fputs(" -i, --interval SECONDS           ICMP echo request interval\n", out);
    fputs(" -G, --gracetime SECONDS          number of seconds to wait for responses\n", out);
    fputs(" -Q, --tos NUMBER                 type of service field in IP header\n", out);
    fputs(" -e, --mpls                       display information from ICMP extensions\n", out);
    fputs(" -Z, --timeout SECONDS            seconds to keep probe sockets open\n", out);
    fputs("     --cache SECONDS              skip recently seen hops for SECONDS\n", out);
#ifdef SO_MARK
    fputs(" -M, --mark MARK                  mark each sent packet\n", out);
#endif
    fputs(" -r, --report                     output using report mode\n", out);
    fputs(" -w, --report-wide                output wide report\n", out);
    fputs("     --report-on-exit             print report after curses exits\n", out);
    fputs(" -c, --report-cycles COUNT        set the number of pings sent\n", out);
#ifdef HAVE_JANSSON
    fputs(" -j, --json                       output json\n", out);
#endif
    fputs(" -x, --xml                        output xml\n", out);
    fputs(" -C, --csv                        output comma separated values\n", out);
    fputs(" -l, --raw                        output raw format\n", out);
    fputs(" -p, --split                      split output\n", out);
#ifdef HAVE_CURSES
    fputs(" -t, --curses                     use curses terminal interface\n", out);
    fputs("     --displaymode MODE           select initial display mode\n", out);
    fputs("     --compact                    start curses interface in compact mode\n", out);
    fputs("     --scale SCALE                set stripchart scale thresholds\n", out);
#endif
#ifdef HAVE_GTK
    fputs(" -g, --gtk                        use GTK+ xwindow interface\n", out);
#endif
    fputs(" -n, --no-dns                     do not resolve host names\n", out);
    fputs(" -b, --show-ips                   show IP numbers and host names\n", out);
    fputs(" -o, --order FIELDS               select output fields\n", out);
#ifdef HAVE_IPINFO
    fputs(" -y, --ipinfo FIELDS              select IP information fields in output\n",
          out);
    fputs(" -z, --aslookup                   display AS number\n", out);
    fputs("     --ipinfo_provider4           provider for IPv4 AS lookups\n", out);
#ifdef ENABLE_IPV6
    fputs("     --ipinfo_provider6           provider for IPv6 AS lookups\n", out);
#endif
#endif
    fputs(" -h, --help                       display this help and exit\n", out);
    fputs(" -v, --version                    output version information and exit\n", out);
    fputs("\n", out);
    fputs("See the 'man 8 mtr' for details.\n", out);
    exit(out == stderr ? EXIT_FAILURE : EXIT_SUCCESS);
}


static void append_to_names(
    names_t ** names_head,
    const char *item)
{
    names_t **name_tail = names_head;

    while (*name_tail) {
        name_tail = &(*name_tail)->next;
    }

    names_t *name = calloc(1, sizeof(names_t));
    if (name == NULL) {
        error(EXIT_FAILURE, errno, "memory allocation failure");
    }
    name->name = xstrdup(item);
    name->next = NULL;

    *name_tail = name;
}

static int parse_target_port(
    const char *port)
{
    int remoteport = strtoint_or_err(port, "invalid argument");

    if (remoteport < 1 || MaxPort < remoteport) {
        error(EXIT_FAILURE, 0, "Illegal port number: %d", remoteport);
    }

    return remoteport;
}

static void split_target_port(
    names_t *names,
    int mtrtype)
{
    if (mtrtype == IPPROTO_ICMP) {
        return;
    }

    while (names != NULL) {
        char *port = NULL;

        if (names->name[0] == '[') {
            char *close = strchr(names->name, ']');

            if (close && close[1] == ':' && close[2] != '\0') {
                port = close + 2;
                *close = '\0';
                memmove(names->name, names->name + 1, close - names->name);
            }
        } else {
            char *colon = strchr(names->name, ':');

            if (colon && strchr(colon + 1, ':') == NULL && colon[1] != '\0') {
                port = colon + 1;
                *colon = '\0';
            }
        }

        if (port) {
            names->remoteport = parse_target_port(port);
        }

        names = names->next;
    }
}

static void read_from_file(
    names_t ** names,
    const char *filename)
{

    FILE *in;
    char line[512];
    int close_input;
    int read_error;
    int read_errno;
    int in_comment = 0;

    if (!filename || strcmp(filename, "-") == 0) {
        clearerr(stdin);
        in = stdin;
        close_input = 0;
    } else {
        in = fopen(filename, "r");
        if (!in) {
            error(EXIT_FAILURE, errno, "open %s", filename);
        }
        close_input = 1;
    }

    while (fgets(line, sizeof(line), in)) {
        char *comment;
        char *name;

        if (in_comment) {
            in_comment = strchr(line, '\n') == NULL;
            continue;
        }
        comment = strchr(line, '#');
        if (comment) {
            in_comment = strchr(comment, '\n') == NULL;
            *comment = '\0';
        }
        name = trim(line, '\0');
        if (*name) {
            append_to_names(names, name);
        }
    }

    read_error = ferror(in);
    read_errno = errno;

    if (close_input && fclose(in)) {
        error(EXIT_FAILURE, errno, "close %s", filename);
    }

    if (read_error) {
        error(EXIT_FAILURE, read_errno, "ferror %s", filename);
    }
}

/*
 * If the file stream is associated with a regular file, lock the file
 * in order coordinate writes to a common file from multiple mtr
 * instances. This is useful if, for example, multiple mtr instances
 * try to append results to a common file.
 */

static void lock(
    FILE * f)
{
    int fd;
    struct stat buf;
    static struct flock lock;

    assert(f);

    lock.l_type = F_WRLCK;
    lock.l_start = 0;
    lock.l_whence = SEEK_END;
    lock.l_len = 0;
    lock.l_pid = getpid();

    fd = fileno(f);
    if ((fstat(fd, &buf) == 0) && S_ISREG(buf.st_mode)) {
        if (fcntl(fd, F_SETLKW, &lock) == -1) {
            error(0, errno, "fcntl (ignored)");
        }
    }
}

/*
 * If the file stream is associated with a regular file, unlock the
 * file (which presumably has previously been locked).
 */

static void unlock(
    FILE * f)
{
    int fd;
    struct stat buf;
    static struct flock lock;

    assert(f);

    lock.l_type = F_UNLCK;
    lock.l_start = 0;
    lock.l_whence = SEEK_END;
    lock.l_len = 0;
    lock.l_pid = getpid();

    fd = fileno(f);
    if ((fstat(fd, &buf) == 0) && S_ISREG(buf.st_mode)) {
        if (fcntl(fd, F_SETLKW, &lock) == -1) {
            error(0, errno, "fcntl (ignored)");
        }
    }
}


static void init_fld_options(
    struct mtr_ctl *ctl)
{
    int i;

    memset(ctl->fld_index, -1, FLD_INDEX_SZ*sizeof(ctl->fld_index[0]));

    for (i = 0; data_fields[i].key != 0; i++) {
        ctl->available_options[i] = data_fields[i].key;
        ctl->fld_index[data_fields[i].key] = i;
    }
    ctl->available_options[i++] = '_';
    ctl->available_options[i] = 0;
}

static void print_build_feature(
    const char *name,
    int enabled)
{
    printf("  %-8s %s\n", name, enabled ? "yes" : "no");
}

static void print_version(
    int verbose)
{
    printf("mtr " PACKAGE_VERSION "\n");

    if (verbose < 2) {
        return;
    }

    puts("features:");
#ifdef ENABLE_IPV6
    print_build_feature("ipv6", 1);
#else
    print_build_feature("ipv6", 0);
#endif
#ifdef HAVE_CURSES
    print_build_feature("curses", 1);
#else
    print_build_feature("curses", 0);
#endif
#ifdef HAVE_CURSESW
    print_build_feature("cursesw", 1);
#else
    print_build_feature("cursesw", 0);
#endif
#ifdef ENABLE_BRAILLE
    print_build_feature("braille", 1);
#else
    print_build_feature("braille", 0);
#endif
#ifdef HAVE_GTK
    print_build_feature("gtk", 1);
#else
    print_build_feature("gtk", 0);
#endif
#ifdef HAVE_JANSSON
    print_build_feature("json", 1);
#else
    print_build_feature("json", 0);
#endif
#ifdef HAVE_IPINFO
    print_build_feature("ipinfo", 1);
#else
    print_build_feature("ipinfo", 0);
#endif
#ifdef SO_MARK
    print_build_feature("mark", 1);
#else
    print_build_feature("mark", 0);
#endif
}


#ifdef HAVE_CURSES
static void set_fixed_scale(
    struct mtr_ctl *ctl,
    const int *thresholds)
{
    int i;

    for (i = 0; i < MTR_SCALE_THRESHOLDS; i++) {
        ctl->scale[i] = thresholds[i] * 1000;
    }
    ctl->fixed_scale = 1;
}


static void parse_scale(
    struct mtr_ctl *ctl,
    const char *scale_arg)
{
    static const int fast_scale[MTR_SCALE_THRESHOLDS] = {
        1, 2, 3, 4, 5, 10, 20, 40, 80
    };
    static const int average_scale[MTR_SCALE_THRESHOLDS] = {
        5, 15, 25, 35, 45, 55, 101, 200, 400
    };
    static const int slow_scale[MTR_SCALE_THRESHOLDS] = {
        50, 100, 150, 200, 300, 500, 750, 1000, 2000
    };
    const char *cursor = scale_arg;
    int thresholds[MTR_SCALE_THRESHOLDS];
    int previous = -1;
    int i;

    if (!strcmp(scale_arg, "fast")) {
        set_fixed_scale(ctl, fast_scale);
        return;
    }
    if (!strcmp(scale_arg, "average")) {
        set_fixed_scale(ctl, average_scale);
        return;
    }
    if (!strcmp(scale_arg, "slow")) {
        set_fixed_scale(ctl, slow_scale);
        return;
    }

    for (i = 0; i < MTR_SCALE_THRESHOLDS; i++) {
        char *end;
        long threshold;

        errno = 0;
        threshold = strtol(cursor, &end, 10);
        if (cursor == end || errno || threshold < 0 ||
            threshold > INT_MAX / 1000) {
            error(EXIT_FAILURE, 0, "invalid scale threshold: %s", scale_arg);
        }
        if (threshold <= previous) {
            error(EXIT_FAILURE, 0,
                  "scale thresholds must be strictly increasing: %s",
                  scale_arg);
        }

        thresholds[i] = threshold;
        previous = threshold;

        if (i == MTR_SCALE_THRESHOLDS - 1) {
            if (*end) {
                error(EXIT_FAILURE, 0,
                      "scale expects %d thresholds: %s",
                      MTR_SCALE_THRESHOLDS, scale_arg);
            }
        } else if (*end != ':') {
            error(EXIT_FAILURE, 0,
                  "scale expects %d colon-separated thresholds: %s",
                  MTR_SCALE_THRESHOLDS, scale_arg);
        }
        cursor = end + 1;
    }

    set_fixed_scale(ctl, thresholds);
}
#endif


static void parse_arg(
    struct mtr_ctl *ctl,
    names_t ** names,
    int argc,
    char **argv)
{
    int opt;
    int i;
    /* IMPORTANT: when adding or modifying an option:
       0/ try to find a somewhat logical order;
       1/ add the long option name in "long_options" below;
       2/ update the man page (use the same order);
       3/ update the help message (see usage() function).
     */
    enum {
        OPT_DISPLAYMODE = CHAR_MAX + 1,
        OPT_REPORT_ON_EXIT = CHAR_MAX + 2,
        OPT_SCALE = CHAR_MAX + 3,
        OPT_IPINFO4 = CHAR_MAX + 4,
        OPT_COMPACT = CHAR_MAX + 5,
#ifdef ENABLE_IPV6
        OPT_IPINFO6 = CHAR_MAX + 6,
        OPT_CACHE = CHAR_MAX + 7,
#else
        OPT_CACHE = CHAR_MAX + 6,
#endif /* ifdef ENABLE_IPV6 */
    };
    static const struct option long_options[] = {
        /* option name, has argument, NULL, short name */
        {"help", 0, NULL, 'h'},
        {"version", 0, NULL, 'v'},

        {"inet", 0, NULL, '4'}, /* IPv4 only */
#ifdef ENABLE_IPV6
        {"inet6", 0, NULL, '6'},        /* IPv6 only */
#endif
        {"filename", 1, NULL, 'F'},

        {"report", 0, NULL, 'r'},
        {"report-wide", 0, NULL, 'w'},
        {"report-on-exit", 0, NULL, OPT_REPORT_ON_EXIT},
        {"xml", 0, NULL, 'x'},
#ifdef HAVE_CURSES
        {"curses", 0, NULL, 't'},
#endif
#ifdef HAVE_GTK
        {"gtk", 0, NULL, 'g'},
#endif
        {"raw", 0, NULL, 'l'},
        {"csv", 0, NULL, 'C'},
#ifdef HAVE_JANSSON
        {"json", 0, NULL, 'j'},
#endif
#ifdef HAVE_CURSES
        {"displaymode", 1, NULL, OPT_DISPLAYMODE},
        {"compact", 0, NULL, OPT_COMPACT},
        {"scale", 1, NULL, OPT_SCALE},
#endif
        {"split", 0, NULL, 'p'},        /* BL */
        /* maybe above should change to -d 'x' */

        {"no-dns", 0, NULL, 'n'},
        {"show-ips", 0, NULL, 'b'},
        {"order", 1, NULL, 'o'},        /* fields to display & their order */
#ifdef HAVE_IPINFO
        {"ipinfo", 1, NULL, 'y'},       /* IP info lookup */
        {"aslookup", 0, NULL, 'z'},     /* Do AS lookup (--ipinfo 0) */
        {"ipinfo_provider4", 1, NULL, OPT_IPINFO4},
#ifdef ENABLE_IPV6
        {"ipinfo_provider6", 1, NULL, OPT_IPINFO6},
#endif
#endif

        {"interval", 1, NULL, 'i'},
        {"report-cycles", 1, NULL, 'c'},
        {"psize", 1, NULL, 's'},        /* overload psize<0, ->rand(min,max) */
        {"bitpattern", 1, NULL, 'B'},   /* -1 random, otherwise 0..255 */
        {"tos", 1, NULL, 'Q'},  /* typeof service (0,255) */
        {"mpls", 0, NULL, 'e'},
        {"interface", 1, NULL, 'I'},
        {"address", 1, NULL, 'a'},
        {"first-ttl", 1, NULL, 'f'},    /* -f & -m are borrowed from traceroute */
        {"max-ttl", 1, NULL, 'm'},
        {"due-ttl", 1, NULL, 'D'},
        {"max-unknown", 1, NULL, 'U'},
        {"max-display-path", 1, NULL, 'E'},
        {"udp", 0, NULL, 'u'},  /* UDP (default is ICMP) */
        {"tcp", 0, NULL, 'T'},  /* TCP (default is ICMP) */
#ifdef HAS_SCTP
        {"sctp", 0, NULL, 'S'}, /* SCTP (default is ICMP) */
#endif
        {"port", 1, NULL, 'P'}, /* target port number for TCP/SCTP/UDP */
        {"localport", 1, NULL, 'L'},    /* source port number for UDP */
        {"timeout", 1, NULL, 'Z'},      /* timeout for probe sockets */
        {"gracetime", 1, NULL, 'G'},    /* gracetime for replies after last probe */
        {"cache", 1, NULL, OPT_CACHE},  /* skip probes to recently seen hops */
#ifdef SO_MARK
        {"mark", 1, NULL, 'M'}, /* use SO_MARK */
#endif
        {NULL, 0, NULL, 0}
    };
    enum { num_options = sizeof(long_options) / sizeof(struct option) };
    char short_options[num_options * 2];
    size_t n, p;
    int version_count = 0;

    for (n = p = 0; n < num_options; n++) {
        if (CHAR_MAX < long_options[n].val) {
            continue;
        }
        short_options[p] = long_options[n].val;
        p++;
        if (long_options[n].has_arg == 1) {
            short_options[p] = ':';
            p++;
        }
        /* optional options need two ':', but ignore them now as they are not in use */
    }

    while (1) {
        opt = getopt_long(argc, argv, short_options, long_options, NULL);
        if (opt == -1)
            break;

        switch (opt) {
        case 'v':
            version_count++;
            break;
        case 'h':
            usage(stdout);
            break;

        case 'r':
            ctl->DisplayMode = DisplayReport;
            break;
        case 'w':
            ctl->reportwide = 1;
            ctl->DisplayMode = DisplayReport;
            break;
        case OPT_REPORT_ON_EXIT:
            ctl->ReportOnExit = 1;
            break;
#ifdef HAVE_CURSES
        case 't':
            ctl->DisplayMode = DisplayCurses;
            break;
#endif
#ifdef HAVE_GTK
        case 'g':
            ctl->DisplayMode = DisplayGTK;
            break;
#endif
        case 'p':              /* BL */
            ctl->DisplayMode = DisplaySplit;
            break;
        case 'l':
            ctl->DisplayMode = DisplayRaw;
            break;
        case 'C':
            ctl->DisplayMode = DisplayCSV;
            break;
#ifdef HAVE_JANSSON
        case 'j':
            ctl->DisplayMode = DisplayJSON;
            break;
#endif
        case 'x':
            ctl->DisplayMode = DisplayXML;
            break;

#ifdef HAVE_CURSES
        case OPT_DISPLAYMODE:
            ctl->display_mode =
                strtoint_or_err(optarg, "invalid argument");
            if ((DisplayModeMAX - 1) < ctl->display_mode)
                error(EXIT_FAILURE, 0, "value out of range (%d - %d): %s",
                      DisplayModeDefault, (DisplayModeMAX - 1), optarg);
            break;
        case OPT_COMPACT:
            ctl->CompactLayout = 1;
            break;
        case OPT_SCALE:
            parse_scale(ctl, optarg);
            break;
#endif
        case 'c':
            ctl->MaxPing =
                strtoint_or_err(optarg, "invalid argument");
            ctl->ForceMaxPing = 1;
            break;
        case 's':
            ctl->cpacketsize =
                strtoint_or_err(optarg, "invalid argument");
            if (abs(ctl->cpacketsize) < MINPACKET || abs(ctl->cpacketsize) > MAXPACKET) {
                error(EXIT_FAILURE, 0, "value of of range (%d - %d)", MINPACKET, MAXPACKET);
            }
            break;
        case 'I':
            ctl->InterfaceName = optarg;
            break;
        case 'a':
            ctl->InterfaceAddress = optarg;
            break;
        case 'e':
            ctl->enablempls = 1;
            break;
        case 'n':
            ctl->dns = 0;
            break;
        case 'i':
            ctl->WaitTime = strtofloat_or_err(optarg, "invalid argument");
            if (ctl->WaitTime <= 0.0) {
                error(EXIT_FAILURE, 0, "wait time must be positive");
            }
            if (!running_as_root() && ctl->WaitTime < 1.0) {
                error(EXIT_FAILURE, 0,
                      "non-root users cannot request an interval < 1.0 seconds");
            }
            break;
        case 'f':
            ctl->fstTTL = strtoint_or_err(optarg, "invalid argument");
            if (ctl->fstTTL < 1) {      /* prevent 0 hop */
                ctl->fstTTL = 1;
            }
            break;
        case 'F':
            if (access ("/etc/mtr.is.run.under.sudo", F_OK) != 0)
               read_from_file(names, optarg);
            else
               error (EXIT_FAILURE, 0, "-F option is disabled under sudo.\n");
            break;
        case 'm':
            ctl->maxTTL = strtoint_or_err(optarg, "invalid argument");
            if (ctl->maxTTL > (MaxHost - 1)) {
                ctl->maxTTL = MaxHost - 1;
            }
            if (ctl->maxTTL < 1) {      /* prevent 0 hop */
                ctl->maxTTL = 1;
            }
            break;
        case 'D':
            ctl->dueTTL = strtoint_or_err(optarg, "invalid argument");
            if (ctl->dueTTL > (MaxHost - 1)) {
                ctl->dueTTL = MaxHost - 1;
            }
            if (ctl->dueTTL <= 0) {
                error(EXIT_FAILURE, 0, "due TTL must be greater than 0");
            }
            break;
        case 'U':
            ctl->maxUnknown =
                strtoint_or_err(optarg, "invalid argument");
            if (ctl->maxUnknown < 1) {
                ctl->maxUnknown = 1;
            }
            break;
        case 'E':
            ctl->maxDisplayPath = strtoint_or_err(optarg, "invalid argument");
            if (ctl->maxDisplayPath > MAX_PATH) {
                ctl->maxDisplayPath = MAX_PATH;
            }
            break;
        case 'o':
            /* Check option before passing it on to fld_active. */
            if (strlen(optarg) > MAXFLD) {
                error(EXIT_FAILURE, 0, "Too many fields: %s", optarg);
            }
            for (i = 0; optarg[i]; i++) {
                if (!strchr(ctl->available_options, optarg[i])) {
                    error(EXIT_FAILURE, 0, "Unknown field identifier: %c",
                          optarg[i]);
                }
            }
            xstrncpy(ctl->fld_active, optarg, 2 * MAXFLD);
            break;
        case 'B':
            ctl->bitpattern =
                strtoint_or_err(optarg, "invalid argument");
            if (ctl->bitpattern < -1 || ctl->bitpattern > 255) {
                error(EXIT_FAILURE, 0, "value out of range (-1 - 255): %s",
                      optarg);
            }
            break;
        case 'G':
            ctl->GraceTime = strtofloat_or_err(optarg, "invalid argument");
            if (ctl->GraceTime <= 0.0) {
                error(EXIT_FAILURE, 0, "wait time must be positive");
            }
            break;
        case OPT_CACHE:
            ctl->cache_timeout =
                strtoint_or_err(optarg, "invalid argument");
            if (ctl->cache_timeout <= 0) {
                error(EXIT_FAILURE, 0, "cache timeout must be positive");
            }
            ctl->cache = 1;
            break;
        case 'Q':
            ctl->tos =
                strtoint_or_err(optarg, "invalid argument");
            if (ctl->tos > 255 || ctl->tos < 0) {
                error(EXIT_FAILURE, 0, "value out of range (0 - 255): %s",
                      optarg);
            }
            break;
        case 'u':
            if (ctl->mtrtype != IPPROTO_ICMP) {
                error(EXIT_FAILURE, 0,
                      "-u , -T and -S are mutually exclusive");
            }
            ctl->mtrtype = IPPROTO_UDP;
            break;
        case 'T':
            if (ctl->mtrtype != IPPROTO_ICMP) {
                error(EXIT_FAILURE, 0,
                      "-u , -T and -S are mutually exclusive");
            }
            if (!ctl->remoteport) {
                ctl->remoteport = 80;
            }
            ctl->mtrtype = IPPROTO_TCP;
            break;
#ifdef HAS_SCTP
        case 'S':
            if (ctl->mtrtype != IPPROTO_ICMP) {
                error(EXIT_FAILURE, 0,
                      "-u , -T and -S are mutually exclusive");
            }
            if (!ctl->remoteport) {
                ctl->remoteport = 80;
            }
            ctl->mtrtype = IPPROTO_SCTP;
            break;
#endif
        case 'b':
            ctl->show_ips = 1;
            break;
        case 'P':
            ctl->remoteport =
                strtoint_or_err(optarg, "invalid argument");
            if (ctl->remoteport < 1 || MaxPort < ctl->remoteport) {
                error(EXIT_FAILURE, 0, "Illegal port number: %d",
                      ctl->remoteport);
            }
            break;
        case 'L':
            ctl->localport =
                strtoint_or_err(optarg, "invalid argument");
            if (ctl->localport < MinPort || MaxPort < ctl->localport) {
                error(EXIT_FAILURE, 0, "Illegal port number: %d",
                      ctl->localport);
            }
            break;
        case 'Z':
            ctl->probe_timeout =
                strtoint_or_err(optarg, "invalid argument");
            ctl->probe_timeout *= 1000000;
            break;
        case '4':
            ctl->af = AF_INET;
            break;
#ifdef ENABLE_IPV6
        case '6':
            ctl->af = AF_INET6;
            break;
#endif
#ifdef HAVE_IPINFO
        case 'y':
            parse_ipinfo_fields(ctl, optarg);
            break;
        case 'z':
            set_ipinfo_field(ctl, 0);
            break;
        case OPT_IPINFO4:
            ctl->ipinfo_provider4 = optarg;
            break;
#ifdef ENABLE_IPV6
        case OPT_IPINFO6:
            ctl->ipinfo_provider6 = optarg;
            break;
#endif
#endif
#ifdef SO_MARK
        case 'M':
            ctl->mark =
                strtoulong_or_err(optarg, "invalid argument");
            break;
#endif
        default:
            usage(stderr);
        }
    }

    if (version_count > 0) {
        print_version(version_count);
        exit(EXIT_SUCCESS);
    }

    if (ctl->DisplayMode == DisplayReport ||
        ctl->DisplayMode == DisplayTXT ||
#ifdef HAVE_JANSSON
        ctl->DisplayMode == DisplayJSON ||
#endif
        ctl->DisplayMode == DisplayXML ||
        ctl->DisplayMode == DisplayRaw || ctl->DisplayMode == DisplayCSV)
        ctl->Interactive = 0;

    if (ctl->fstTTL > ctl->maxTTL) {
        fprintf (stderr, "%s: firstTTL(%d) cannot be larger than maxTTL(%d). \n",
		argv[0], ctl->fstTTL, ctl->maxTTL);
        exit (1);
        //ctl->fstTTL = ctl->maxTTL;
    }
    if (ctl->dueTTL > 0 && ctl->dueTTL < ctl->fstTTL) {
        fprintf (stderr, "%s: dueTTL(%d) cannot be less than firstTTL(%d). \n",
                argv[0], ctl->dueTTL, ctl->fstTTL);
        exit (1);
    }
    if (ctl->dueTTL > ctl->maxTTL) {
        fprintf (stderr, "%s: dueTTL(%d) cannot be larger than maxTTL(%d). \n",
                argv[0], ctl->dueTTL, ctl->maxTTL);
        exit (1);
    }

    if (optind > argc - 1)
        return;

}


static void parse_mtr_options(
    struct mtr_ctl *ctl,
    names_t ** names,
    char *string)
{
    int argc = 1;
    char *argv[128], *arg, *input, *output, *option_string;
    int quote;

    if (!string)
        return;
    argv[0] = xstrdup(PACKAGE_NAME);
    option_string = xstrdup(string);
    input = option_string;
    output = option_string;

    while ((size_t) argc < (sizeof(argv) / sizeof(argv[0]))) {
        while (*input && isspace((unsigned char) *input))
            input++;
        if (!*input)
            break;

        arg = output;
        quote = 0;
        while (*input) {
            if (quote) {
                if (*input == quote) {
                    input++;
                    quote = 0;
                } else if (*input == '\\' && input[1]) {
                    input++;
                    *output++ = *input++;
                } else {
                    *output++ = *input++;
                }
            } else if (isspace((unsigned char) *input)) {
                break;
            } else if (*input == '"' || *input == '\'') {
                quote = *input++;
            } else if (*input == '\\' && input[1]) {
                input++;
                *output++ = *input++;
            } else {
                *output++ = *input++;
            }
        }

        if (quote) {
            error(EXIT_FAILURE, 0, "unterminated quote in MTR_OPTIONS");
        }
        if (*input && isspace((unsigned char) *input)) {
            input++;
        }

        *output++ = '\0';
        argv[argc++] = arg;
    }
    if (*input) {
        error(0, 0, "Warning: extra arguments ignored: %s", input);
    }

    parse_arg(ctl, names, argc, argv);
    free(option_string);
    free(argv[0]);
    optind = 0;
}

static void init_rand(
    void)
{
    struct timeval tv;

    gettimeofday(&tv, NULL);
    srand(getpid() ^ (getuid() << 16) ^ tv.tv_sec ^ tv.tv_usec);
}

static void unmap_v4mapped_addrinfo(
    int requested_family,
    struct addrinfo *res)
{
#if defined(ENABLE_IPV6) && defined(IN6_IS_ADDR_V4MAPPED)
    struct sockaddr_in6 *addr6;
    struct sockaddr_in addr4;

    if (requested_family != AF_UNSPEC ||
        res == NULL ||
        res->ai_family != AF_INET6 ||
        res->ai_addr == NULL ||
        res->ai_addrlen < sizeof(struct sockaddr_in6)) {
        return;
    }

    addr6 = (struct sockaddr_in6 *) res->ai_addr;
    if (!IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr)) {
        return;
    }

    memset(&addr4, 0, sizeof(addr4));
    addr4.sin_family = AF_INET;
    addr4.sin_port = addr6->sin6_port;
    memcpy(&addr4.sin_addr,
           &addr6->sin6_addr.s6_addr[sizeof(addr6->sin6_addr.s6_addr) -
                                     sizeof(addr4.sin_addr)],
           sizeof(addr4.sin_addr));

    memcpy(res->ai_addr, &addr4, sizeof(addr4));
    res->ai_addrlen = sizeof(addr4);
    res->ai_family = AF_INET;
#else
    (void) requested_family;
    (void) res;
#endif
}

static int interface_address_family(
    const char *address)
{
    struct in_addr addr4;
#ifdef ENABLE_IPV6
    struct in6_addr addr6;
#endif

    if (address == NULL)
        return AF_UNSPEC;

    if (inet_pton(AF_INET, address, &addr4) == 1)
        return AF_INET;

#ifdef ENABLE_IPV6
    if (inet_pton(AF_INET6, address, &addr6) == 1)
        return AF_INET6;
#endif

    return AF_UNSPEC;
}

static int preferred_address_family(
    const struct mtr_ctl *ctl)
{
    int family;

    if (ctl->af != DEFAULT_AF || ctl->InterfaceAddress == NULL)
        return ctl->af;

    family = interface_address_family(ctl->InterfaceAddress);
    if (family != AF_UNSPEC)
        return family;

    return ctl->af;
}

static int resolve_target_address(
    int preferred_family,
    int fallback_family,
    const char *name,
    struct addrinfo **res)
{
    int gai_error;
    struct addrinfo hints;
    int family = preferred_family;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = family;
    hints.ai_socktype = SOCK_DGRAM;
#ifdef AI_IDN
    hints.ai_flags = AI_IDN;
#endif
    gai_error = getaddrinfo(name, NULL, &hints, res);
    if (gai_error && preferred_family != fallback_family) {
        family = fallback_family;
        hints.ai_family = family;
        gai_error = getaddrinfo(name, NULL, &hints, res);
    }

    if (!gai_error)
        unmap_v4mapped_addrinfo(family, *res);

    return gai_error;
}

/*
    For historical reasons, we need a hostent structure to represent
    our remote target for probing.  The obsolete way of doing this
    would be to use gethostbyname().  We'll use getaddrinfo() instead
    to generate the hostent.
*/
int get_addrinfo_from_name(
    struct mtr_ctl *ctl,
    struct addrinfo **res,
    const char *name)
{
    int gai_error;

    /* gethostbyname2() is deprecated so we'll use getaddrinfo() instead. */
    gai_error = resolve_target_address(
        preferred_address_family(ctl), ctl->af, name, res);
    if (gai_error) {
        if (gai_error == EAI_SYSTEM)
            error(0, 0, "Failed to resolve host: %s", name);
        else
            error(0, 0, "Failed to resolve host: %s: %s", name,
                  gai_strerror(gai_error));

        return -1;
    }

    ctl->af = (*res)->ai_family;
    return 0;
}


static int count_names(
    names_t *names)
{
    int count = 0;

    while (names != NULL) {
        count++;
        names = names->next;
    }

    return count;
}


static int validate_report_targets(
    struct mtr_ctl *ctl,
    names_t *names)
{
    struct mtr_ctl lookup_ctl = *ctl;
    bool first = true;

    lookup_ctl.af = preferred_address_family(ctl);

    while (names != NULL) {
        int gai_error;
        struct addrinfo *res = NULL;
        int preferred = lookup_ctl.af;
        int fallback = first ? ctl->af : lookup_ctl.af;

        gai_error = resolve_target_address(
            preferred, fallback, names->name, &res);
        if (gai_error) {
            if (gai_error == EAI_SYSTEM) {
                error(0, 0, "Failed to resolve host: %s", names->name);
            } else {
                error(0, 0, "Failed to resolve host: %s: %s", names->name,
                      gai_strerror(gai_error));
            }
#if defined(ENABLE_IPV6) && defined(EAI_ADDRFAMILY)
            if (gai_error == EAI_ADDRFAMILY && lookup_ctl.af != AF_UNSPEC) {
                error(0, 0,
                      "multiple report targets must use the same address family");
            }
#endif
            return -1;
        }

        lookup_ctl.af = res->ai_family;
        freeaddrinfo(res);
        names = names->next;
        first = false;
    }

    ctl->af = lookup_ctl.af;
    return 0;
}


int main(
    int argc,
    char **argv)
{
    int exit_val = EXIT_SUCCESS;
    names_t *names_head = NULL;
    names_t *names_walk;

    myname = argv[0];
    struct mtr_ctl ctl;
    memset(&ctl, 0, sizeof(ctl));
    /* initialize non-null values */
    ctl.Interactive = 1;
    ctl.MaxPing = 10;
    ctl.WaitTime = 1.0;
    ctl.GraceTime = 5.0;
    ctl.cache_timeout = 60;
    ctl.dns = 1;
    ctl.use_dns = 1;
    ctl.cpacketsize = 64;
    ctl.af = DEFAULT_AF;
    ctl.mtrtype = IPPROTO_ICMP;
    ctl.fstTTL = 1;
    ctl.maxTTL = 30;
    ctl.dueTTL = 0;
    ctl.maxUnknown = 12;
    ctl.maxDisplayPath = 8;
    ctl.probe_timeout = 10 * 1000000;
    ctl.ipinfo_no = -1;
    ctl.ipinfo_field_count = 0;
    ctl.ipinfo_max = -1;
#ifdef HAVE_IPINFO
    ctl.ipinfo_provider4 = "origin.asn.cymru.com";
#ifdef ENABLE_IPV6
    ctl.ipinfo_provider6 = "origin6.asn.cymru.com";
#endif
#endif

    xstrncpy(ctl.fld_active, "LS NABWV", 2 * MAXFLD);

    /*
       mtr used to be suid root.  It should not be with this version.
       We'll check so that we can notify people using installation
       mechanisms with obsolete assumptions.
     */
    if ((geteuid() != getuid()) || (getegid() != getgid())) {
        error(EXIT_FAILURE, errno, "mtr should not run suid");
    }

    /* This will check if stdout/stderr writing is successful */
    atexit(close_stdout);

    /* Set encoding for reports */
    setlocale(LC_CTYPE, "C.UTF-8");

    /* reset the random seed */
    init_rand();

    display_detect(&ctl, &argc, &argv);
    ctl.display_mode = DisplayModeDefault;

    /* The field options are now in a static array all together,
       but that requires a run-time initialization. */
    init_fld_options(&ctl);

    parse_mtr_options(&ctl, &names_head, getenv("MTR_OPTIONS"));

    parse_arg(&ctl, &names_head, argc, argv);

    while (optind < argc) {
        char *name = argv[optind++];
        append_to_names(&names_head, name);
    }

    /* default: localhost. */
    if (!names_head)
        append_to_names(&names_head, "localhost");

    split_target_port(names_head, ctl.mtrtype);

    /* Validate that port is not specified with ICMP protocol */
    if (ctl.mtrtype == IPPROTO_ICMP && ctl.remoteport != 0) {
        error(EXIT_FAILURE, 0, "port number specified (-P) but protocol is ICMP; use -T (TCP) or -u (UDP)");
    }

    if (!ctl.Interactive && count_names(names_head) > 1 &&
        validate_report_targets(&ctl, names_head) != 0) {
        return EXIT_FAILURE;
    }

    int default_remoteport = ctl.remoteport;
    names_walk = names_head;
    while (names_walk != NULL) {

        ctl.Hostname = names_walk->name;
        ctl.remoteport =
            names_walk->remoteport ? names_walk->remoteport : default_remoteport;
        if (gethostname(ctl.LocalHostname, sizeof(ctl.LocalHostname))) {
            xstrncpy(ctl.LocalHostname, "UNKNOWNHOST",
                     sizeof(ctl.LocalHostname));
        }

        struct addrinfo *res = NULL;
        if (get_addrinfo_from_name(&ctl, &res, ctl.Hostname) != 0) {
            if (ctl.Interactive)
                exit(EXIT_FAILURE);
            else {
                exit_val = EXIT_FAILURE;
                names_walk = names_walk->next;
                continue;
            }
        }

        if (net_open(&ctl, res) != 0) {
            error(0, 0, "Unable to start net module");
            if (ctl.Interactive)
                exit(EXIT_FAILURE);
            else {
                exit_val = EXIT_FAILURE;
                names_walk = names_walk->next;
                continue;
            }
        }

        freeaddrinfo(res);

        lock(stdout);
        dns_open();
        display_open(&ctl);

        display_loop(&ctl);

        net_end_transit();
        display_close(&ctl);
        dns_close();
        unlock(stdout);

        if (ctl.Interrupted) {
            exit_val = 128 + SIGINT;
            break;
        }
        if (ctl.Interactive)
            break;
        else
            names_walk = names_walk->next;

    }

    net_close();

    while (names_head != NULL) {
        names_t *item = names_head;
        free(item->name);
        item->name = NULL;
        names_head = item->next;
        free(item);
        item = NULL;
    }

    return exit_val;
}
