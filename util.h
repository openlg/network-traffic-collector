//
// Created by Leon on 2024/12/25.
//

#ifndef NETWORK_TRAFFIC_COLLECTOR_UTIL_H
#define NETWORK_TRAFFIC_COLLECTOR_UTIL_H

#include <stddef.h>

/* user, nice, system, idle, iowait, irq, softirq -- the first seven fields of
 * the aggregate "cpu" line in /proc/stat. */
#define CPU_TICK_FIELDS 7

/* Upper bound on how many mounted filesystems one report carries. */
#define DISK_MAX 16
#define DISK_PATH_MAX 128

typedef struct {
    long     total;
    long     used;
    double    usage;
} Meter;

typedef struct {
    char      mount[DISK_PATH_MAX];
    char      device[DISK_PATH_MAX];
    char      fstype[32];
    long long total;
    long long used;
    double    usage;
} DiskUsage;

char *xstrdup(const char *s);
void readable_size(double long bytes, char *result);
long parse_time(const char *time_str);

void generate_random_string(int length, char* random_string);
int contains(const char *haystack, const char *needle);

/* Whole-machine memory usage. `usage` is a fraction: used / total. */
Meter get_memory_meter();

/* Whole-machine CPU usage over a one-second window. `usage` is a fraction of
 * all cores combined; `total` is the online core count. Kept for standalone
 * callers; the report loop uses read_cpu_ticks()/cpu_usage_between() so the
 * sample covers the whole reporting interval instead. */
Meter get_cpu_meter();

/* Snapshot the aggregate CPU counters. Zero-filled when /proc/stat cannot be
 * read, which makes a following cpu_usage_between() answer 0 instead of
 * dividing by a garbage delta. */
void read_cpu_ticks(unsigned long long ticks[CPU_TICK_FIELDS]);

/* Busy fraction between two snapshots: every field except idle and iowait
 * counts as work. A zero or shrinking delta answers 0. */
double cpu_usage_between(const unsigned long long previous[CPU_TICK_FIELDS],
                         const unsigned long long current[CPU_TICK_FIELDS]);

/* Fills up to `max` entries with one record per distinct mounted block device
 * and returns the count written (0 when nothing qualifies). */
int get_disk_usage(DiskUsage *disks, int max);

/* Renders those records as the JSON array carried in metadata.disks. Always
 * writes either a complete array or "[]", never a truncated one. */
void format_disk_json(const DiskUsage *disks, int count, char *buffer, size_t size);

#endif //NETWORK_TRAFFIC_COLLECTOR_UTIL_H
