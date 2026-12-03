//
// Created by Leon on 2024/5/23.
//

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <printf.h>
#include <ctype.h>
#include <unistd.h>
#include "util.h"
#include <time.h>

// A mount path carrying a quote or backslash would need JSON escaping; such a
// mount is skipped rather than emitted as a malformed payload.
static int has_unsafe_json_chars(const char *text) {
    return strchr(text, '"') != NULL || strchr(text, '\\') != NULL;
}

const char *suffix[] = {"B", "KB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"};

const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const int charset_size = sizeof(charset) - 1;

char *xstrdup(const char *s) {
    char *t;
    t = strdup(s);
    if (!t) abort();
    return t;
}

void readable_size(double long bytes, char *result) {
    long double size = bytes;
    int i = 0;
    if (bytes > 0) {
        while (size >= 1024 && i < (sizeof(suffix) / sizeof(suffix[0])) - 1) {
            size /= 1024;
            i++;
        }
    }
    sprintf(result, "%.2Lf%s", size, suffix[i]);
}


long parse_time(const char *time_str) {
    long total_seconds = 0;
    long len = strlen(time_str);
    char *num_str = (char *)malloc(len); // 分配一个足够大的缓冲区
    int num_index = 0;

    for (int i = 0; i < len; i++) {
        if (isdigit(time_str[i])) {
            num_str[num_index++] = time_str[i];
        } else {
            num_str[num_index] = '\0'; // 终止字符串
            int value = atol(num_str); // 将数字字符串转换为长整型

            switch (time_str[i]) {
                case 's':
                    total_seconds += value;
                    break;
                case 'm':
                    total_seconds += value * 60;
                    break;
                case 'h':
                    total_seconds += value * 3600;
                    break;
                default:
                    fprintf(stderr, "Unknown time unit: %c\n", time_str[i]);
                    break;
            }
            num_index = 0; // 重置数字缓冲区索引
        }
    }

    free(num_str); // 释放缓冲区
    return total_seconds;
}

void generate_random_string(int length, char *random_string) {
    if (length <= 0) return;

    srand(time(NULL));

    for (int i = 0; i < length; ++i) {
        random_string[i] = charset[rand() % charset_size];
    }
	random_string[length] = '\0';
}

int contains(const char *haystack, const char *needle) {
	return strstr(haystack, needle) != NULL;
}

#ifdef __linux__
#include <sys/statvfs.h>
#define BUFFER_SIZE 1024

Meter get_memory_meter_linux() {
    Meter meter = {0, 0, 0};

    FILE *fp = fopen("/proc/meminfo", "r");
    if (fp == NULL) {
        return meter;
    }

    // Match on the key, never on line position: /proc/meminfo is a sequence of
    // key/value pairs, and only "MemTotal:" and "MemAvailable:" are needed.
    long total_kb = -1, free_kb = -1, available_kb = -1;
    char buffer[BUFFER_SIZE];

    while (fgets(buffer, sizeof(buffer), fp) != NULL) {
        long value;
        if (total_kb < 0 && sscanf(buffer, "MemTotal: %ld kB", &value) == 1) {
            total_kb = value;
        } else if (free_kb < 0 && sscanf(buffer, "MemFree: %ld kB", &value) == 1) {
            free_kb = value;
        } else if (available_kb < 0 && sscanf(buffer, "MemAvailable: %ld kB", &value) == 1) {
            available_kb = value;
        }
        if (total_kb >= 0 && free_kb >= 0 && available_kb >= 0) {
            break;
        }
    }
    fclose(fp);

    if (total_kb <= 0) {
        return meter;
    }

    // Kernels before 3.14 have no MemAvailable; MemFree is the conservative
    // stand-in there (it reports more usage, never less).
    long effective_available = available_kb >= 0 ? available_kb : (free_kb > 0 ? free_kb : 0);
    if (effective_available > total_kb) {
        effective_available = total_kb;
    }

    meter.total = total_kb * 1024;
    meter.used = (total_kb - effective_available) * 1024;
    meter.usage = (double)meter.used/(double)meter.total;

    return meter;
}

// Function to read the CPU statistics from /proc/stat
void read_cpu_ticks(unsigned long long ticks[CPU_TICK_FIELDS]) {
	FILE *fp;
	char line[256];

	memset(ticks, 0, sizeof(unsigned long long) * CPU_TICK_FIELDS);

	fp = fopen("/proc/stat", "r");
	if (!fp) {
		return;
	}
	if (fgets(line, sizeof(line), fp) == NULL) {
		fclose(fp);
		return;
	}
	fclose(fp);

	// user, nice, system, idle, iowait, irq, softirq. Newer kernels append
	// steal/guest/guest_nice; those are not read, so they stay out of the sum.
	sscanf(line, "cpu %llu %llu %llu %llu %llu %llu %llu",
		   &ticks[0], &ticks[1], &ticks[2],
		   &ticks[3], &ticks[4], &ticks[5],
		   &ticks[6]);
}

static int is_denied_filesystem(const char *fstype) {
    static const char *denied[] = {
        "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
        "pstore", "bpf", "tracefs", "debugfs", "securityfs", "configfs",
        "fusectl", "mqueue", "hugetlbfs", "autofs", "ramfs", "squashfs",
        "overlay", "nsfs", "rpc_pipefs", "binfmt_misc", "efivarfs", NULL
    };
    for (int i = 0; denied[i] != NULL; i++) {
        if (strcmp(fstype, denied[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int get_disk_usage(DiskUsage *disks, int max) {
    if (disks == NULL || max <= 0) {
        return 0;
    }

    FILE *fp = fopen("/proc/mounts", "r");
    if (fp == NULL) {
        return 0;
    }

    int count = 0;
    char line[512], device[256], mount[256], fstype[64];

    while (count < max && fgets(line, sizeof(line), fp) != NULL) {
        if (sscanf(line, "%255s %255s %63s", device, mount, fstype) != 3) {
            continue;
        }
        // Only real block devices: pseudo filesystems and overlay mounts carry
        // no capacity a user can act on, and tmpfs reports RAM as disk.
        if (strncmp(device, "/dev/", 5) != 0 || is_denied_filesystem(fstype)) {
            continue;
        }
        if (has_unsafe_json_chars(device) || has_unsafe_json_chars(mount)) {
            continue;
        }
        // A path longer than the record can hold is skipped, not truncated: a
        // clipped mount point names a different filesystem.
        if (strlen(mount) >= DISK_PATH_MAX || strlen(device) >= DISK_PATH_MAX ||
            strlen(fstype) >= sizeof(disks[count].fstype)) {
            continue;
        }

        // One record per block device. A device mounted more than once (bind
        // mounts) keeps the shortest mount path, which is the real mount point.
        int existing = -1;
        for (int i = 0; i < count; i++) {
            if (strcmp(disks[i].device, device) == 0) {
                existing = i;
                break;
            }
        }
        if (existing >= 0) {
            if (strlen(mount) < strlen(disks[existing].mount)) {
                memcpy(disks[existing].mount, mount, strlen(mount) + 1);
            }
            continue;
        }

        struct statvfs info;
        if (statvfs(mount, &info) != 0 || info.f_blocks == 0) {
            continue;
        }

        unsigned long long total = (unsigned long long)info.f_blocks * info.f_frsize;
        unsigned long long free_bytes = (unsigned long long)info.f_bfree * info.f_frsize;
        unsigned long long available = (unsigned long long)info.f_bavail * info.f_frsize;
        unsigned long long used = total > free_bytes ? total - free_bytes : 0;

        // Same denominator df uses for its Use% column: reserved blocks that
        // only root can consume are not capacity, so they are excluded.
        double usage = 0.0;
        if (used + available > 0) {
            usage = (double)used / (double)(used + available);
        }
        if (usage > 1.0) {
            usage = 1.0;
        }

        memcpy(disks[count].mount, mount, strlen(mount) + 1);
        memcpy(disks[count].device, device, strlen(device) + 1);
        memcpy(disks[count].fstype, fstype, strlen(fstype) + 1);
        disks[count].total = (long long)total;
        disks[count].used = (long long)used;
        disks[count].usage = usage;
        count++;
    }

    fclose(fp);
    return count;
}
#elif __APPLE__
#include <sys/sysctl.h>
#include <sys/mount.h>
#include <mach/vm_statistics.h>
#include <mach/mach.h>
#include <libc.h>

Meter get_memory_meter_macos() {
    Meter meter = {0, 0, 0};

    int64_t mem_size;
    size_t size = sizeof(mem_size);
    sysctlbyname("hw.memsize", &mem_size, &size, NULL, 0);
    meter.total = mem_size;

    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    vm_statistics64_data_t vm_info;
    kern_return_t ret = host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info_t)&vm_info, &count);
    if (ret == KERN_SUCCESS) {
        long page_size = sysconf(_SC_PAGESIZE);
        // Active + wired + compressed: the pages that cannot be handed out
        // again without swapping or decompression.
        long used_pages = (long)(vm_info.active_count + vm_info.wire_count + vm_info.compressor_page_count);
        meter.used = (long)(used_pages * page_size);
        meter.usage = (double)meter.used / (double)meter.total;
    }

    return meter;
}

void read_cpu_ticks(unsigned long long ticks[CPU_TICK_FIELDS]) {
    memset(ticks, 0, sizeof(unsigned long long) * CPU_TICK_FIELDS);

    // Single aggregate sample; PROCESSOR_CPU_LOAD_INFO would need a per-CPU
    // array walk and a vm_deallocate of the returned buffer.
    host_cpu_load_info_data_t cpuLoad;
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    kern_return_t ret = host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO,
                                        (host_info_t)&cpuLoad, &count);
    if (ret != KERN_SUCCESS) {
        return;
    }

    // Same layout as the Linux fields so one calculation serves both platforms.
    ticks[0] = cpuLoad.cpu_ticks[CPU_STATE_USER];
    ticks[1] = cpuLoad.cpu_ticks[CPU_STATE_NICE];
    ticks[2] = cpuLoad.cpu_ticks[CPU_STATE_SYSTEM];
    ticks[3] = cpuLoad.cpu_ticks[CPU_STATE_IDLE];
}

int get_disk_usage(DiskUsage *disks, int max) {
    if (disks == NULL || max <= 0) {
        return 0;
    }

    struct statfs *mounts = NULL;
    int mounted = getmntinfo(&mounts, MNT_NOWAIT);
    if (mounted <= 0 || mounts == NULL) {
        return 0;
    }

    int count = 0;
    for (int i = 0; i < mounted && count < max; i++) {
        struct statfs *entry = &mounts[i];
        if (strcmp(entry->f_fstypename, "devfs") == 0 ||
            strcmp(entry->f_fstypename, "autofs") == 0 ||
            strcmp(entry->f_fstypename, "map") == 0) {
            continue;
        }
        if (has_unsafe_json_chars(entry->f_mntonname) || has_unsafe_json_chars(entry->f_mntfromname)) {
            continue;
        }
        if (entry->f_blocks == 0) {
            continue;
        }

        // Skipped rather than truncated: a clipped mount point names a
        // different filesystem.
        if (strlen(entry->f_mntonname) >= DISK_PATH_MAX ||
            strlen(entry->f_mntfromname) >= DISK_PATH_MAX ||
            strlen(entry->f_fstypename) >= sizeof(disks[count].fstype)) {
            continue;
        }

        // One record per mounted device, keeping the shortest mount path.
        int existing = -1;
        for (int j = 0; j < count; j++) {
            if (strcmp(disks[j].device, entry->f_mntfromname) == 0) {
                existing = j;
                break;
            }
        }
        if (existing >= 0) {
            if (strlen(entry->f_mntonname) < strlen(disks[existing].mount)) {
                memcpy(disks[existing].mount, entry->f_mntonname,
                       strlen(entry->f_mntonname) + 1);
            }
            continue;
        }

        unsigned long long total = (unsigned long long)entry->f_blocks * entry->f_bsize;
        unsigned long long free_bytes = (unsigned long long)entry->f_bfree * entry->f_bsize;
        unsigned long long available = (unsigned long long)entry->f_bavail * entry->f_bsize;
        unsigned long long used = total > free_bytes ? total - free_bytes : 0;

        double usage = 0.0;
        if (used + available > 0) {
            usage = (double)used / (double)(used + available);
        }
        if (usage > 1.0) {
            usage = 1.0;
        }

        memcpy(disks[count].mount, entry->f_mntonname, strlen(entry->f_mntonname) + 1);
        memcpy(disks[count].device, entry->f_mntfromname, strlen(entry->f_mntfromname) + 1);
        memcpy(disks[count].fstype, entry->f_fstypename, strlen(entry->f_fstypename) + 1);
        disks[count].total = (long long)total;
        disks[count].used = (long long)used;
        disks[count].usage = usage;
        count++;
    }

    return count;
}

#endif

/* Renders the records as a JSON array. An entry that does not fit is dropped
 * whole, so the result is either a complete array or "[]", never truncated. */
void format_disk_json(const DiskUsage *disks, int count, char *buffer, size_t size) {
	int emitted = 0;
	size_t used = (size_t)snprintf(buffer, size, "[");
	if (used >= size) {
		buffer[0] = '\0';
		return;
	}
	for (int i = 0; i < count; i++) {
		char entry[256];
		int written = snprintf(entry, sizeof(entry),
							   "%s{\"mount\":\"%s\",\"device\":\"%s\",\"fstype\":\"%s\","
							   "\"total\":%lld,\"used\":%lld,\"usage\":%.4f}",
							   emitted ? "," : "",
							   disks[i].mount, disks[i].device, disks[i].fstype,
							   disks[i].total, disks[i].used, disks[i].usage);
		if (written < 0 || (size_t)written >= sizeof(entry)) {
			continue;
		}
		if (used + (size_t)written + 2 > size) {	// room for ']' and the NUL
			break;
		}
		memcpy(buffer + used, entry, (size_t)written);
		used += (size_t)written;
		emitted++;
	}
	buffer[used++] = ']';
	buffer[used] = '\0';
}

double cpu_usage_between(const unsigned long long previous[CPU_TICK_FIELDS],
                         const unsigned long long current[CPU_TICK_FIELDS]) {
	unsigned long long total_delta = 0, busy_delta = 0;

	for (int i = 0; i < CPU_TICK_FIELDS; i++) {
		// A counter that shrank means the snapshot is unusable (wrapped or
		// reset); contributing zero keeps a garbage delta out of the ratio.
		unsigned long long delta = current[i] >= previous[i] ? current[i] - previous[i] : 0;
		total_delta += delta;
		if (i != 3 && i != 4) {	// everything but idle and iowait is work
			busy_delta += delta;
		}
	}

	if (total_delta == 0) {
		return 0.0;
	}
	return (double)busy_delta / (double)total_delta;
}

Meter get_memory_meter() {
#ifdef __linux__
    return get_memory_meter_linux();
#elif __APPLE__
    return get_memory_meter_macos();
#endif
}

Meter get_cpu_meter() {
    Meter meter = {0, 0, 0};
    unsigned long long previous[CPU_TICK_FIELDS], current[CPU_TICK_FIELDS];

    meter.total = sysconf(_SC_NPROCESSORS_ONLN);

    read_cpu_ticks(previous);
    sleep(1);
    read_cpu_ticks(current);

    meter.usage = cpu_usage_between(previous, current);
    return meter;
}