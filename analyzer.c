#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fnmatch.h>
#include <json-c/json.h>

#define MAX_PROCESSES 12000
#define MAX_EVENTS 20000
#define MAX_LINE 8192
#define FIELD_SIZE 2048
#define SMALL_FIELD 128
#define PREFIX_SIZE 8192

typedef struct {
    int pid;
    int ppid;
    int event_count;
    char executable[512];
} Process;

typedef struct {
    int pid;
    int ppid;
    char intent[64];
    char path[FIELD_SIZE];
    char action[64];
    char protocol[SMALL_FIELD];
    char dest_ip[SMALL_FIELD];
    int dest_port;
    long long payload_bytes;
    int has_port;
    int has_payload;
    int is_network;
    int missing_path;
    int flagged;
    char severity[16];
    char reason[192];
    int occurrences;
} Event;

typedef struct {
    const char *pattern;
    const char *operation;
} WhitelistRule;

static Process processes[MAX_PROCESSES];
static Event events[MAX_EVENTS];

static int process_count = 0;
static int event_count = 0;

static int total = 0;
static int valid = 0;
static int malformed = 0;
static int reads = 0;
static int writes = 0;
static int deletes = 0;
static int clones = 0;
static int process_execs = 0;
static int allowed = 0;
static int denied = 0;
static int errors = 0;
static int socket_events = 0;
static int connect_events = 0;
static int transmit_events = 0;
static int other_network_events = 0;

static int whitelisted_events = 0;
static int review_events = 0;
static int missing_path_events = 0;
static int unique_event_overflow = 0;
static int unresolved_connect_events = 0;

/* Whitelist rules: path AND operation must match. */
static WhitelistRule whitelist[] = {

    /* System libraries */
    {"/lib*/**", "FILE_READ"},
    {"/usr/lib*/**", "FILE_READ"},

    /* System binaries */
    {"/bin/*", "FILE_READ"},
    {"/usr/bin/*", "FILE_READ"},
    {"/sbin/*", "FILE_READ"},
    {"/usr/sbin/*", "FILE_READ"},

    /* Configuration and certificates */
    {"/etc/ssl/certs/**", "FILE_READ"},
    {"/etc/resolv.conf", "FILE_READ"},
    {"/etc/hosts", "FILE_READ"},
    {"/usr/share/zoneinfo/**", "FILE_READ"},
    {"/usr/lib/locale/**", "FILE_READ"},

    /* Device files */
    {"/dev/null", "FILE_READ"},
    {"/dev/null", "FILE_WRITE"},
    {"/dev/zero", "FILE_READ"},
    {"/dev/urandom", "FILE_READ"},

    /* APT cache */
    {"/var/cache/apt/**", "FILE_READ"},
    {"/var/cache/apt/**", "FILE_WRITE"},

    /* NPM cache */
    {"/root/.npm/**", "FILE_READ"},
    {"/root/.npm/**", "FILE_WRITE"},

    /* Python cache */
    {"/root/.cache/pip/**", "FILE_READ"},
    {"/root/.cache/pip/**", "FILE_WRITE"},

    /* Node GYP cache */
    {"/root/.cache/node-gyp/**", "FILE_READ"},
    {"/root/.cache/node-gyp/**", "FILE_WRITE"},

    /* Package database: reads only */
    {"/var/lib/dpkg/**", "FILE_READ"},

    /* Temporary directories: reads only */
    {"/tmp/**", "FILE_READ"},
    {"/var/tmp/**", "FILE_READ"},

    /* Kernel information: reads only */
    {"/proc/**", "FILE_READ"},
    {"/sys/**", "FILE_READ"},

    /* Common runtime configuration reads */
    {"/etc/ld.so.cache", "FILE_READ"},
    {"/usr/share/locale/locale.alias", "FILE_READ"},
    {"/etc/nsswitch.conf", "FILE_READ"},
    {"/etc/passwd", "FILE_READ"},
    {"/usr/share/terminfo/**", "FILE_READ"},
    {"/etc/bash.bashrc", "FILE_READ"},
    {"/root/.bashrc", "FILE_READ"},
    {"/root/.inputrc", "FILE_READ"},
    {"/etc/inputrc", "FILE_READ"},

    /* Namespace setup and terminal operations observed in the test */
    {"/proc/self/uid_map", "FILE_WRITE"},
    {"/proc/self/setgroups", "FILE_WRITE"},
    {"/proc/self/gid_map", "FILE_WRITE"},
    {"/dev/tty", "FILE_WRITE"},
    {"/dev/pts/**", "FILE_READ"},

    /* User-requested shell history suppression.
       WARNING: this also hides possible attempts to inspect or alter history. */
    {"/root/.bash_history", "FILE_READ"},
    {"/root/.bash_history", "FILE_WRITE"}
};

#define WHITELIST_COUNT \
    (sizeof(whitelist) / sizeof(whitelist[0]))

static int find_process(int pid) {
    for (int i = 0; i < process_count; i++) {
        if (processes[i].pid == pid)
            return i;
    }
    return -1;
}

static void copy_field(char *dst, size_t dst_size,
                       const char *src, const char *fallback) {
    snprintf(dst, dst_size, "%s", src ? src : fallback);
}

static int same_event(const Event *a, const Event *b) {
    if (a->pid != b->pid || a->ppid != b->ppid ||
        strcmp(a->intent, b->intent) != 0 ||
        strcmp(a->action, b->action) != 0 ||
        a->is_network != b->is_network)
        return 0;

    if (a->is_network) {
        return strcmp(a->protocol, b->protocol) == 0 &&
               strcmp(a->dest_ip, b->dest_ip) == 0 &&
               a->dest_port == b->dest_port &&
               a->has_payload == b->has_payload &&
               (!a->has_payload || a->payload_bytes == b->payload_bytes);
    }

    return strcmp(a->path, b->path) == 0 &&
           a->missing_path == b->missing_path;
}

/* Aggregate identical events for the report; the original log is untouched. */
static void record_event(const Event *source) {

    int index = find_process(source->pid);

    if (index < 0) {
        if (process_count >= MAX_PROCESSES)
            return;

        index = process_count++;
        processes[index].pid = source->pid;
        processes[index].ppid = source->ppid;
        processes[index].event_count = 0;
    }

    if (strcmp(source->intent, "PROCESS_EXEC") == 0)
        snprintf(processes[index].executable,
                 sizeof(processes[index].executable), "%s", source->path);

    processes[index].event_count++;

    if (processes[index].ppid <= 0 && source->ppid > 0)
        processes[index].ppid = source->ppid;

    for (int i = 0; i < event_count; i++) {
        if (same_event(&events[i], source)) {
            events[i].occurrences++;
            return;
        }
    }

    if (event_count >= MAX_EVENTS) {
        unique_event_overflow++;
        return;
    }

    events[event_count] = *source;
    events[event_count].occurrences = 1;
    event_count++;
}

/* Check whether an event matches a whitelist rule. */
static int is_noise_event(const Event *e) {

    for (size_t i = 0; i < WHITELIST_COUNT; i++) {

        if (strcmp(e->intent, whitelist[i].operation) == 0 &&
            fnmatch(whitelist[i].pattern, e->path, 0) == 0) {
            return 1;
        }
    }



    return 0;
}


static const char *process_executable_context(int pid) {
    const char *nearest = NULL;
    for (int depth = 0; depth < 32 && pid > 0; depth++) {
        int index = find_process(pid);
        if (index < 0) return nearest;
        if (processes[index].executable[0]) {
            const char *candidate = processes[index].executable;
            if (strcmp(candidate, "/usr/sbin/update-ca-certificates") == 0)
                return candidate;
            if (!nearest) nearest = candidate;
        }
        pid = processes[index].ppid;
    }
    return nearest;
}

static int matches_path(const char *path, const char *const patterns[], size_t count) {
    for (size_t i = 0; i < count; i++)
        if (fnmatch(patterns[i], path, 0) == 0) return 1;


    return 0;
}

/* These are review indicators, not proof that an event is malicious. */
static int is_package_setup_process(const char *path) {
    return path && (
        strcmp(path, "/usr/sbin/dpkg-preconfigure") == 0 ||
        strcmp(path, "/usr/share/debconf/frontend") == 0 ||
        fnmatch("/var/lib/dpkg/info/*.config", path, 0) == 0 ||
        fnmatch("/var/lib/dpkg/info/*.postinst", path, 0) == 0);
}

static int is_apt_process(const char *path) {
    return path && (
        strcmp(path, "/usr/bin/apt") == 0 ||
        strcmp(path, "/usr/bin/apt-get") == 0 ||
        fnmatch("/usr/lib/apt/methods/*", path, 0) == 0 ||
        strcmp(path, "/usr/bin/sqv") == 0);
}

static int is_dpkg_process(const char *path) {
    return path && strcmp(path, "/usr/bin/dpkg") == 0;
}

static int has_suffix(const char *value, const char *suffix) {
    size_t value_len = strlen(value), suffix_len = strlen(suffix);
    return value_len >= suffix_len &&
           strcmp(value + value_len - suffix_len, suffix) == 0;
}

static void classify_finding(Event *ev, const char *executable) {
    static const char *const secret_reads[] = {
        "/root/.ssh/**", "/home/*/.ssh/**", "/root/.aws/**",
        "/home/*/.aws/**", "/root/.gnupg/**", "/home/*/.gnupg/**",
        "/root/.config/gcloud/**", "/home/*/.config/gcloud/**",
        "/etc/shadow", "/root/.npmrc", "/home/*/.npmrc",
        "/root/.git-credentials", "/home/*/.git-credentials"
    };
    static const char *const sensitive_writes[] = {
        "/etc/cron*", "/etc/cron*/**", "/etc/systemd/system/**",
        "/etc/hosts", "/etc/resolv.conf", "/root/.bashrc",
        "/root/.profile", "/home/*/.bashrc", "/home/*/.profile",
        "/bin/**", "/sbin/**", "/usr/bin/**", "/usr/sbin/**", "/etc/passwd"
    };
    static const char *const sensitive_deletes[] = {
        "/var/log/**", "/root/.bash_history", "/root/.zsh_history",
        "/home/*/.bash_history", "/home/*/.zsh_history",
        "/etc/cron*", "/etc/cron*/**", "/etc/systemd/system/**"
    };
    static const char *const temp_paths[] = {
        "/tmp/**", "/var/tmp/**", "/dev/shm/**"
    };

    if (strcmp(ev->intent, "FILE_READ") == 0 &&
        matches_path(ev->path, secret_reads,
                     sizeof(secret_reads) / sizeof(secret_reads[0]))) {
        ev->flagged = 1;
        if (is_package_setup_process(executable)) {
            snprintf(ev->severity, sizeof(ev->severity), "REVIEW");
            snprintf(ev->reason, sizeof(ev->reason), "sensitive-file read during package setup; inspect package provenance and script");
        } else {
            snprintf(ev->severity, sizeof(ev->severity), "HIGH");
            snprintf(ev->reason, sizeof(ev->reason), "read from a sensitive credential or account file");
        }
    } else if (strcmp(ev->intent, "FILE_WRITE") == 0 &&
        is_dpkg_process(executable) &&
        (has_suffix(ev->path, ".dpkg-new") ||
         has_suffix(ev->path, ".dpkg-tmp") ||
         has_suffix(ev->path, ".dpkg-old"))) {
        /* dpkg stages package files under temporary suffixes before rename. */
        return;
    } else if (strcmp(ev->intent, "FILE_WRITE") == 0 &&
        matches_path(ev->path, sensitive_writes,
                     sizeof(sensitive_writes) / sizeof(sensitive_writes[0]))) {
        ev->flagged = 1;
        snprintf(ev->severity, sizeof(ev->severity), "REVIEW");
        snprintf(ev->reason, sizeof(ev->reason), "write to a system, startup, or persistence-sensitive path");
    } else if (strcmp(ev->intent, "FILE_WRITE") == 0 &&
        (is_apt_process(executable) ||
         fnmatch("/tmp/ca-certificates.tmp.*", ev->path, 0) == 0 ||
         (executable && strcmp(executable, "/usr/sbin/update-ca-certificates") == 0))) {
        /* APT verification and the CA update tool create temporary files routinely. */
        return;
    } else if (strcmp(ev->intent, "FILE_WRITE") == 0 &&
        matches_path(ev->path, temp_paths,
                     sizeof(temp_paths) / sizeof(temp_paths[0]))) {
        ev->flagged = 1;
        snprintf(ev->severity, sizeof(ev->severity), "REVIEW");
        snprintf(ev->reason, sizeof(ev->reason), "write to a temporary execution area");
    } else if (strcmp(ev->intent, "FILE_DELETE") == 0 &&
        is_apt_process(executable) &&
        fnmatch("/var/log/apt/**", ev->path, 0) == 0) {
        /* APT maintains its own eipp log during package transactions. */
        return;
    } else if (strcmp(ev->intent, "FILE_DELETE") == 0 &&
        matches_path(ev->path, sensitive_deletes,
                     sizeof(sensitive_deletes) / sizeof(sensitive_deletes[0]))) {
        ev->flagged = 1;
        snprintf(ev->severity, sizeof(ev->severity), "HIGH");
        snprintf(ev->reason, sizeof(ev->reason), "delete of logs, shell history, or persistence configuration");
    } else if (strcmp(ev->intent, "PROCESS_EXEC") == 0 &&
        matches_path(ev->path, temp_paths,
                     sizeof(temp_paths) / sizeof(temp_paths[0]))) {
        ev->flagged = 1;
        snprintf(ev->severity, sizeof(ev->severity), "HIGH");
        snprintf(ev->reason, sizeof(ev->reason), "execution from a temporary directory");
    } else if (ev->is_network && strcmp(ev->intent, "CONNECT") == 0) {
        /* Unparsed addresses and DNS resolver lookups are telemetry, not IOCs. */
        if (!ev->dest_ip[0] || !ev->has_port || ev->dest_port == 53)
            return;
        if (executable && fnmatch("/usr/lib/apt/methods/*", executable, 0) == 0)
            return;
        ev->flagged = 1;
        snprintf(ev->severity, sizeof(ev->severity), "REVIEW");
        snprintf(ev->reason, sizeof(ev->reason), "outbound connection needs registry or domain context");
    }
}


static void write_finding(FILE *out, const Event *ev) {
    fprintf(out, "[%s] %s | PID %d PPID %d | ",
            ev->severity, ev->reason, ev->pid, ev->ppid);
    if (ev->is_network) {
        fprintf(out, "%s destination=%s port=%d", ev->intent,
                ev->dest_ip[0] ? ev->dest_ip : "unknown",
                ev->has_port ? ev->dest_port : 0);
    } else {
        fprintf(out, "%s %s", ev->intent, ev->path);
    }
    fputc('\n', out);
}

static int is_visited(int pid, const int visited[],
                      int visited_count) {

    for (int i = 0; i < visited_count; i++) {
        if (visited[i] == pid)
            return 1;
    }



    return 0;
}

static int count_children(int pid, const int visited[],
                          int visited_count) {

    int count = 0;

    for (int i = 0; i < process_count; i++) {

        if (processes[i].ppid == pid &&
            processes[i].pid != pid &&
            !is_visited(processes[i].pid,
                        visited, visited_count)) {
            count++;
        }
    }

    return count;
}

static void print_tree(int pid, const char *prefix,
                       int is_last, int is_root,
                       int visited[], int *visited_count) {

    if (is_visited(pid, visited, *visited_count) ||
        *visited_count >= MAX_PROCESSES)
        return;

    int index = find_process(pid);

    if (index < 0)
        return;

    visited[(*visited_count)++] = pid;

    printf("%s", prefix);

    if (!is_root)
        printf("%s", is_last ? "└── " : "├── ");

    printf("PID: %d (PPID: %d, Events: %d)\n",
           processes[index].pid,
           processes[index].ppid,
           processes[index].event_count);

    int child_count = count_children(
        pid, visited, *visited_count);

    int child_number = 0;

    for (int i = 0; i < process_count; i++) {

        int child_pid = processes[i].pid;

        if (processes[i].ppid != pid ||
            child_pid == pid ||
            is_visited(child_pid, visited, *visited_count))
            continue;

        child_number++;

        char child_prefix[PREFIX_SIZE];

        snprintf(child_prefix, sizeof(child_prefix),
                 "%s%s", prefix,
                 is_root ? "" :
                 (is_last ? "    " : "│   "));

        print_tree(child_pid, child_prefix,
                   child_number == child_count,
                   0, visited, visited_count);
    }
}

static void print_activities(void) {

    printf("\n========== PROCESS ACTIVITIES ==========\n");

    for (int p = 0; p < process_count; p++) {

        int visible = 0;

        for (int e = 0; e < event_count; e++) {

            if (events[e].pid == processes[p].pid &&
                !events[e].missing_path &&
                !is_noise_event(&events[e])) {
                visible++;
            }
        }

        if (visible == 0)
            continue;

        printf("\nPID: %d (total events: %d)\n",
               processes[p].pid, processes[p].event_count);

        for (int e = 0; e < event_count; e++) {

            const Event *ev = &events[e];

            if (ev->pid != processes[p].pid ||
                ev->missing_path ||
                is_noise_event(ev))
                continue;

            if (ev->is_network) {

                printf("  %-16s | %-7s | ",
                       ev->intent, ev->action);

                if (ev->protocol[0])
                    printf("protocol=%s ", ev->protocol);

                if (ev->dest_ip[0])
                    printf("destination=%s ", ev->dest_ip);

                if (ev->has_port)
                    printf("port=%d ", ev->dest_port);

                if (ev->has_payload)
                    printf("payload_bytes=%lld ",
                           ev->payload_bytes);

                if (ev->occurrences > 1)
                    printf("count=%d ", ev->occurrences);
                printf("\n");

            } else {

                printf("  %-16s | %-7s | %s",
                       ev->intent, ev->action, ev->path);
                if (ev->occurrences > 1)
                    printf(" | count=%d", ev->occurrences);
                printf("\n");
            }
        }
    }
}

static const char *get_string(struct json_object *obj,
                              const char *key) {

    struct json_object *field;

    if (json_object_object_get_ex(obj, key, &field) &&
        json_object_is_type(field, json_type_string)) {
        return json_object_get_string(field);
    }

    return NULL;
}

static int get_int(struct json_object *obj,
                   const char *key, int fallback) {

    struct json_object *field;

    if (json_object_object_get_ex(obj, key, &field))
        return json_object_get_int(field);

    return fallback;
}

int main(int argc, char *argv[]) {

    const char *filename =
        argc > 1 ? argv[1] : "depsandbox.log";
    const char *finding_filename =
        argc > 2 ? argv[2] : "suspicious-report.log";

    if (strcmp(filename, finding_filename) == 0) {
        fprintf(stderr, "Raw log and suspicious report must be different files.\n");
        return 1;
    }

    FILE *file = fopen(filename, "r");

    if (!file) {
        perror("Unable to open log file");
        return 1;
    }

    FILE *finding_file = fopen(finding_filename, "w");
    if (!finding_file) {
        perror("Unable to write suspicious report");
        fclose(file);
        return 1;
    }
    fprintf(finding_file, "DEPSANDBOX FLAGGED ACTIVITY\n");
    fprintf(finding_file, "Source log: %s\n", filename);
    fprintf(finding_file, "Flags are review indicators, not proof of maliciousness.\n\n");
    int findings = 0;
    int high_findings = 0;
    int review_findings = 0;

    char line[MAX_LINE];

    while (fgets(line, sizeof(line), file)) {

        /* Skip plain-text supervisor messages. */
        if (line[0] != '{')
            continue;

        total++;

        struct json_object *obj =
            json_tokener_parse(line);

        if (!obj ||
            !json_object_is_type(obj, json_type_object)) {

            malformed++;

            if (obj)
                json_object_put(obj);

            continue;
        }

        Event ev;
        memset(&ev, 0, sizeof(ev));

        ev.pid = get_int(obj, "pid", 0);
        ev.ppid = get_int(obj, "ppid", 0);

        const char *intent = get_string(obj, "intent");
        const char *event_name = get_string(obj, "event");
        const char *path = get_string(obj, "path");
        const char *action = get_string(obj, "action");
        const char *protocol = get_string(obj, "protocol");
        const char *dest_ip = get_string(obj, "dest_ip");

        if (ev.pid <= 0 || (!intent && !event_name)) {

            malformed++;
            json_object_put(obj);
            continue;
        }

        if (intent) {

            copy_field(ev.intent, sizeof(ev.intent),
                       intent, "UNKNOWN");

            ev.missing_path = (!path || path[0] == '\0');

            copy_field(ev.path, sizeof(ev.path),
                       path, "(no path recorded)");

            copy_field(ev.action, sizeof(ev.action),
                       action, "UNKNOWN");

            if (strcmp(intent, "FILE_READ") == 0)
                reads++;

            else if (strcmp(intent, "FILE_WRITE") == 0)
                writes++;

            else if (strcmp(intent, "FILE_DELETE") == 0)
                deletes++;

            else if (strcmp(intent, "CLONE") == 0)
                clones++;
            else if (strcmp(intent, "PROCESS_EXEC") == 0)
                process_execs++;

        } else {

            ev.is_network = 1;

            copy_field(ev.intent, sizeof(ev.intent),
                       event_name, "NETWORK_EVENT");

            copy_field(ev.path, sizeof(ev.path), "", "");

            copy_field(ev.action, sizeof(ev.action),
                       action, "OBSERVED");

            copy_field(ev.protocol, sizeof(ev.protocol),
                       protocol, "");

            copy_field(ev.dest_ip, sizeof(ev.dest_ip),
                       dest_ip, "");

            ev.dest_port = get_int(obj, "dest_port", 0);
            ev.has_port = ev.dest_port > 0;

            struct json_object *payload_field;

            if (json_object_object_get_ex(
                    obj, "payload_bytes", &payload_field)) {

                ev.payload_bytes =
                    json_object_get_int64(payload_field);

                ev.has_payload = 1;
            }

            if (strcmp(event_name, "SOCKET_CREATE") == 0)
                socket_events++;

            else if (strcmp(event_name, "CONNECT") == 0) {
                connect_events++;
                if (!dest_ip || !*dest_ip || get_int(obj, "dest_port", 0) <= 0)
                    unresolved_connect_events++;
            }

            else if (strcmp(event_name, "DATA_TRANSMIT") == 0)
                transmit_events++;

            else
                other_network_events++;
        }

        if (action && strcmp(action, "ALLOW") == 0)
            allowed++;

        else if (action && strcmp(action, "DENY") == 0)
            denied++;

        else if (action && strcmp(action, "ERROR") == 0)
            errors++;

        valid++;

        /* Whitelist filtering counters. */
        if (!ev.is_network) {

            if (ev.missing_path)
                missing_path_events++;

            else if (is_noise_event(&ev))
                whitelisted_events++;

            else
                review_events++;
        }

        /* Resolve the latest executable observed for this PID. */
        const char *executable = NULL;
        if (strcmp(ev.intent, "PROCESS_EXEC") == 0) {
            executable = ev.path;
        } else {
            executable = process_executable_context(ev.pid);
        }

        /* Stream findings so they are not lost when the summary table fills. */
        classify_finding(&ev, executable);
        if (ev.flagged) {
            write_finding(finding_file, &ev);
            findings++;
            if (strcmp(ev.severity, "HIGH") == 0)
                high_findings++;
            else if (strcmp(ev.severity, "REVIEW") == 0)
                review_findings++;
        }

        /* Preserve every event for process analysis. */
        record_event(&ev);

        json_object_put(obj);
    }

    fclose(file);
    if (findings == 0)
        fprintf(finding_file, "No configured indicators matched. This does not prove the package is safe.\n");
    fprintf(finding_file,
            "\n=== FLAG SUMMARY ===\n"
            "HIGH: %d\n"
            "REVIEW: %d\n"
            "TOTAL FLAGGED EVENT RECORDS (duplicates included): %d\n",
            high_findings, review_findings, findings);
    fclose(finding_file);

    printf("\n========== DEPSANDBOX SECURITY REPORT ==========\n");

    printf("Log file             : %s\n", filename);
    printf("Event records        : %d\n", total);
    printf("Valid events         : %d\n", valid);
    printf("Malformed events     : %d\n", malformed);

    printf("\n[FILE / PROCESS OPERATIONS]\n");

    printf("File read requests   : %d\n", reads);
    printf("File write requests  : %d\n", writes);
    printf("Delete attempts      : %d\n", deletes);
    printf("Process creation     : %d\n", clones);
    printf("Process exec events  : %d\n", process_execs);

    printf("\n[NETWORK EVENTS]\n");

    printf("Socket creation      : %d\n", socket_events);
    printf("Connection attempts  : %d\n", connect_events);
    printf("Data transmit events : %d\n", transmit_events);
    printf("Connections without destination: %d\n", unresolved_connect_events);
    printf("Other network events : %d\n", other_network_events);

    printf("\n[RECORDED ACTIONS]\n");

    printf("ALLOW                : %d\n", allowed);
    printf("DENY                 : %d\n", denied);
    printf("ERROR                : %d\n", errors);

    printf("\n========== EVENT FILTERING ==========\n");

    printf("Whitelisted events   : %d\n", whitelisted_events);
    printf("Events for review    : %d\n", review_events);
    printf("Missing-path events  : %d\n", missing_path_events);
    printf("File events counted  : %d\n",
           reads + writes + deletes);
    printf("Filter total         : %d\n",
           whitelisted_events + review_events + missing_path_events);

    printf("=====================================\n");
    printf("\n[REPORT COMPRESSION]\n");
    printf("Unique event groups  : %d\n", event_count);
    printf("Unique groups omitted: %d\n", unique_event_overflow);
    printf("Raw events retained  : YES (original log unchanged)\n");

    printf("\n[PROCESS SUMMARY]\n");

    printf("Unique PIDs observed : %d\n", process_count);

    printf("\n========== PROCESS TREE ==========\n");

    int visited[MAX_PROCESSES];
    int visited_count = 0;

    for (int i = 0; i < process_count; i++) {

        if (find_process(processes[i].ppid) < 0 &&
            !is_visited(processes[i].pid,
                        visited, visited_count)) {

            print_tree(processes[i].pid, "", 1, 1,
                       visited, &visited_count);
        }
    }

    for (int i = 0; i < process_count; i++) {

        if (!is_visited(processes[i].pid,
                        visited, visited_count)) {

            printf("\n[Unconnected process records]\n");

            print_tree(processes[i].pid, "", 1, 1,
                       visited, &visited_count);
        }
    }

    printf("==================================\n");

    print_activities();



    printf("\nFlagged events       : %d (written to %s)\n", findings, finding_filename);

    return 0;
}
