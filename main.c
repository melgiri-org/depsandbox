#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <seccomp.h>
#include <arpa/inet.h>
#include <sched.h>
#include <netinet/in.h>
#include <limits.h>
#include "analyzer.h"


// Escape a pathname before writing it into a JSON string.
static void log_json_string(FILE *file, const char *value) {
    fputc('"', file);
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (*p == '"' || *p == '\\') {
            fputc('\\', file);
            fputc(*p, file);
        } else if (*p < 0x20) {
            fprintf(file, "\\u%04x", (unsigned int)*p);
        } else {
            fputc(*p, file);
        }
    }
    fputc('"', file);
}

pid_t get_parent_pid(pid_t target_pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", target_pid);
    
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[128];
    pid_t ppid = -1;

    // Read through the status file line by line looking for "PPid:"
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "PPid:", 5) == 0) {
            sscanf(line + 5, "%d", &ppid);
            break;
        }
    }
    fclose(f);
    return ppid;
}

/* Seccomp supplies a thread ID; Tgid identifies its owning process. */
static pid_t get_thread_group_pid(pid_t tid) {
    char path[64], line[128];
    snprintf(path, sizeof(path), "/proc/%d/status", tid);
    FILE *f = fopen(path, "r");
    if (!f) return tid;
    pid_t tgid = tid;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Tgid:", 5) == 0) {
            sscanf(line + 5, "%d", &tgid);
            break;
        }
    }
    fclose(f);
    return tgid;
}

// Helper function to send a file descriptor over a UNIX domain socket
int send_fd(int socket, int fd) {
    struct msghdr msg = {0};
    struct cmsghdr *cmsg;
    char buf[CMSG_SPACE(sizeof(int))] = {0};
    char dummy = ' ';
    struct iovec io = { &dummy, 1 };

    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);

    cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    *((int *)CMSG_DATA(cmsg)) = fd;

    return sendmsg(socket, &msg, 0);
}

// Helper function to receive a file descriptor over a UNIX domain socket
int recv_fd(int socket) {
    struct msghdr msg = {0};
    struct cmsghdr *cmsg;
    char buf[CMSG_SPACE(sizeof(int))] = {0};
    char dummy;
    struct iovec io = { &dummy, 1 };

    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);

    if (recvmsg(socket, &msg, 0) < 0) return -1;

    cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) return -1;

    return *((int *)CMSG_DATA(cmsg));
}


static int read_tracee_string(pid_t pid, unsigned long remote,
                              char *buffer, size_t capacity) {
    if (!remote || capacity < 2) return 0;
    struct iovec local = { .iov_base = buffer, .iov_len = capacity - 1 };
    struct iovec target = { .iov_base = (void *)remote, .iov_len = capacity - 1 };
    ssize_t n = process_vm_readv(pid, &local, 1, &target, 1, 0);
    if (n <= 0) { buffer[0] = '\0'; return 0; }
    buffer[n] = '\0';
    return 1;
}

static void absolute_tracee_path(pid_t pid, int dirfd, const char *raw,
                                 char *out, size_t capacity) {
    if (!raw || !*raw) { out[0] = '\0'; return; }
    if (raw[0] == '/') { snprintf(out, capacity, "%s", raw); return; }
    char proc_path[80], base[PATH_MAX];
    if (dirfd == AT_FDCWD)
        snprintf(proc_path, sizeof(proc_path), "/proc/%d/cwd", pid);
    else
        snprintf(proc_path, sizeof(proc_path), "/proc/%d/fd/%d", pid, dirfd);
    ssize_t n = readlink(proc_path, base, sizeof(base) - 1);
    if (n <= 0) { snprintf(out, capacity, "%s", raw); return; }
    base[n] = '\0';
    size_t used = strnlen(base, sizeof(base));
    if (used >= capacity) used = capacity - 1;
    memcpy(out, base, used);
    if (used + 1 < capacity) out[used++] = '/';
    size_t remaining = capacity - used - 1;
    size_t raw_size = strnlen(raw, remaining);
    memcpy(out + used, raw, raw_size);
    out[used + raw_size] = '\0';
}

static void log_file_event(FILE *log_file, pid_t pid, const char *intent,
                           const char *path) {
    fprintf(log_file, "{\"pid\":%d,\"tgid\":%d,\"ppid\":%d,\"intent\":",
            pid, get_thread_group_pid(pid), get_parent_pid(pid));
    log_json_string(log_file, intent);
    fprintf(log_file, ",\"path\":");
    log_json_string(log_file, path);
    fprintf(log_file, ",\"action\":\"OBSERVE\"}\n");
    fflush(log_file);
}

static void log_network_event(FILE *log_file, pid_t pid, const char *event,
                              const char *protocol, const char *ip, int port,
                              long long payload_bytes, int has_payload) {
    fprintf(log_file, "{\"pid\":%d,\"ppid\":%d,\"event\":",
            pid, get_parent_pid(pid));
    log_json_string(log_file, event);
    if (protocol && *protocol) {
        fprintf(log_file, ",\"protocol\":");
        log_json_string(log_file, protocol);
    }
    if (ip && *ip) {
        fprintf(log_file, ",\"dest_ip\":");
        log_json_string(log_file, ip);
    }
    if (port > 0) fprintf(log_file, ",\"dest_port\":%d", port);
    if (has_payload) fprintf(log_file, ",\"payload_bytes\":%lld", payload_bytes);
    fprintf(log_file, ",\"action\":\"OBSERVE\"}\n");
    fflush(log_file);
}

static void read_socket_address(pid_t pid, unsigned long remote,
                                unsigned long length, char *ip,
                                size_t ip_capacity, int *port) {
    struct sockaddr_storage address;
    memset(&address, 0, sizeof(address));
    size_t size = length < sizeof(address) ? (size_t)length : sizeof(address);
    if (!remote || size < sizeof(sa_family_t)) return;
    struct iovec local = { .iov_base = &address, .iov_len = size };
    struct iovec target = { .iov_base = (void *)remote, .iov_len = size };
    if (process_vm_readv(pid, &local, 1, &target, 1, 0) <= 0) return;
    if (address.ss_family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&address;
        inet_ntop(AF_INET, &a->sin_addr, ip, ip_capacity);
        *port = ntohs(a->sin_port);
    } else if (address.ss_family == AF_INET6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&address;
        inet_ntop(AF_INET6, &a->sin6_addr, ip, ip_capacity);
        *port = ntohs(a->sin6_port);
    }
}

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <command> [args...]\n", argv[0]);
		return 1;
	}

	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
		perror("socketpair");
		return 1;
    }

	pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }

    if (pid == 0) {
        // ==================== CHILD PROCESS (Sandbox) ====================
        close(sv[0]); // Close parent socket end

        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) {
            perror("prctl(NO_NEW_PRIVS)");
            exit(1);
        }

		
        // Initialize filter context (Default allow)
        scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
        if (!ctx) {
            perror("seccomp_init");
            exit(1);
        }

        /* Observe file opens, deletes, process execs, and network activity. */
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(openat), 0);
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(unlink), 0);
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(unlinkat), 0);
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(rmdir), 0);
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(execve), 0);
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(execveat), 0);
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(socket), 0);
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(connect), 0);
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(sendto), 0);
        seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(send), 0);

        if (seccomp_load(ctx) < 0) {
            perror("seccomp_load");
            seccomp_release(ctx);
            exit(1);
        }

        // Export the kernel notification file descriptor
        int notif_fd = seccomp_notify_fd(ctx);
        seccomp_release(ctx);

        if (notif_fd < 0) {
            perror("seccomp_export_notif_fd");
            exit(1);
        }

        // Send notif_fd to the parent supervisor process
        if (send_fd(sv[1], notif_fd) < 0) {
            perror("send_fd");
            close(notif_fd);
            exit(1);
		}
		close(notif_fd);
		close(sv[1]);

		// Launch target shell / environment
		const char *prefix[] = {
			"/bin/unshare",
			"-p",
			"--map-root-user",
			"-f",
			"-U",
			"mount", "-t", "devpts", "devpts", "/dev/pts", "-o", "mode=0620,ptmxmode=0666",
			"-R", "root/"
		};
		size_t prefix_len = sizeof(prefix) / sizeof(prefix[0]);

		// User command starts at argv[1] and has (argc - 1) items
		size_t extra_len = (size_t)(argc - 1);

		// Allocate prefix + user command args + trailing NULL
		char **args = malloc((prefix_len + extra_len + 1) * sizeof(char *));
		if (!args) {
			perror("malloc");
			return 1;
		}

		size_t idx = 0;
		for (size_t i = 0; i < prefix_len; i++) {
			args[idx++] = (char *)prefix[i];
		}
		for (int i = 1; i < argc; i++) {
			args[idx++] = argv[i];
		}
		args[idx] = NULL;

		// Optional: print to verify before execvp
		// for (size_t i = 0; args[i] != NULL; i++) {
		//     printf("args[%zu] = %s\n", i, args[i]);
		// }

		execvp(args[0], args);
		perror("execvp failed");
		free(args);
		return 1;
    } else {
        // ==================== PARENT PROCESS (Supervisor) ====================
        close(sv[1]); // Close child socket end
	
        // Receive the notification file descriptor from the child
        int notif_fd = recv_fd(sv[0]);
        close(sv[0]);

        if (notif_fd < 0) {
            perror("recv_fd failed");
            waitpid(pid, NULL, 0);
            return 1;
        }

        // Open local telemetry log file
        const char *log_path = "depsandbox.log";
        FILE *log_file = fopen(log_path, "a");
        if (!log_file) {
            perror("fopen log file");
            close(notif_fd);
            return 1;
        }

        fprintf(log_file, "[depsandbox_log] [INFO] Supervisor active for child PID %d, listening for syscall notifications...\n", pid);
        fflush(log_file);

        // Supervisor Event Loop
        struct seccomp_notif req;
        struct seccomp_notif_resp resp;

        while (1) {
			memset(&req, 0, sizeof(req));
            // Wait for child syscall notification from the kerne
            if (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) {
                if (errno == EINTR) continue;
                // If child exits, ioctl returns ENOENT or ENODEV
                break;
            }

			int syscall_nr = req.data.nr;
			char raw_path[1024] = {0};
			char path[PATH_MAX] = {0};
			int dirfd = AT_FDCWD;
			unsigned long path_ptr = 0;
			unsigned long flags = 0;

			if (syscall_nr == SCMP_SYS(openat)) {
				dirfd = (int)req.data.args[0];
				path_ptr = req.data.args[1];
				flags = req.data.args[2];
			} else if (syscall_nr == SCMP_SYS(unlinkat)) {
				dirfd = (int)req.data.args[0];
				path_ptr = req.data.args[1];
			} else if (syscall_nr == SCMP_SYS(unlink) ||
			           syscall_nr == SCMP_SYS(rmdir)) {
				path_ptr = req.data.args[0];
			} else if (syscall_nr == SCMP_SYS(execve)) {
				path_ptr = req.data.args[0];
			} else if (syscall_nr == SCMP_SYS(execveat)) {
				dirfd = (int)req.data.args[0];
				path_ptr = req.data.args[1];
			} else if (syscall_nr == SCMP_SYS(socket)) {
				int type = (int)req.data.args[1] & 0xf;
				const char *protocol = type == SOCK_STREAM ? "TCP" :
				                       type == SOCK_DGRAM ? "UDP" :
				                       type == SOCK_RAW ? "RAW" : "UNKNOWN";
				log_network_event(log_file, req.pid, "SOCKET_CREATE",
				                  protocol, NULL, 0, 0, 0);
			} else if (syscall_nr == SCMP_SYS(connect)) {
				char ip[INET6_ADDRSTRLEN] = {0};
				int port = 0;
				read_socket_address(req.pid, req.data.args[1],
				                    req.data.args[2], ip, sizeof(ip), &port);
				log_network_event(log_file, req.pid, "CONNECT", NULL,
				                  ip, port, 0, 0);
			} else if (syscall_nr == SCMP_SYS(send) ||
			           syscall_nr == SCMP_SYS(sendto)) {
				char ip[INET6_ADDRSTRLEN] = {0};
				int port = 0;
				if (syscall_nr == SCMP_SYS(sendto) && req.data.args[4])
					read_socket_address(req.pid, req.data.args[4],
					                    req.data.args[5], ip, sizeof(ip), &port);
				/* send/sendto: args[2] is length; args[0] is the socket fd. */
				log_network_event(log_file, req.pid, "DATA_TRANSMIT", NULL,
				                  ip, port, (long long)req.data.args[2], 1);
			}

			if (path_ptr) read_tracee_string(req.pid, path_ptr, raw_path, sizeof(raw_path));
			if (path_ptr) absolute_tracee_path(req.pid, dirfd, raw_path, path, sizeof(path));

			if (syscall_nr == SCMP_SYS(openat) && path_ptr) {
				int access_mode = flags & O_ACCMODE;
				if (access_mode == O_RDONLY)
					log_file_event(log_file, req.pid, "FILE_READ", path);
				else if (access_mode == O_WRONLY || access_mode == O_RDWR ||
				         (flags & (O_CREAT | O_TRUNC | O_APPEND)))
					log_file_event(log_file, req.pid, "FILE_WRITE", path);
			} else if ((syscall_nr == SCMP_SYS(unlink) ||
			            syscall_nr == SCMP_SYS(unlinkat) ||
			            syscall_nr == SCMP_SYS(rmdir)) && path_ptr) {
				log_file_event(log_file, req.pid, "FILE_DELETE", path);
			} else if ((syscall_nr == SCMP_SYS(execve) ||
			            syscall_nr == SCMP_SYS(execveat)) && path_ptr) {
				log_file_event(log_file, req.pid, "PROCESS_EXEC", path);
			}

			// Prepare response: allow the syscall to proceed normally
			memset(&resp, 0, sizeof(resp));
			resp.id = req.id;
			resp.val = 0; // Return 0 (success)
			resp.error = 0;
			resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE; // Let kernel execute the call

			if (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp) < 0) {
				// If child died concurrently, send might fail
				if (errno == ENOENT) continue;
				break;
			}
		}

        // Clean up
        waitpid(pid, NULL, 0);
        fprintf(log_file, "[depsandbox_log] [INFO] Child process exited. Supervisor shutting down.\n");
        fclose(log_file);
        close(notif_fd);
		printf("ok\n");
		int r = entry();
		if (r == 0) {
			char **arg = malloc(sizeof(char *) * argc);
			if (!arg) {
				perror("malloc");
				return 1;
			}

			for (int i = 0; i < argc - 1; i++) {
				arg[i] = argv[i + 1];
			}
			arg[argc - 1] = NULL;


			system("rm depsandbox.log suspicious-report.log");
			execvp(argv[1], arg);

			perror("execvp");
			free(arg);
			return 1;
		}
		system("cat suspicious-report.log");
	}

    return 1;
}
