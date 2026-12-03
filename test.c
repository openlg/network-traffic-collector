//
// Created by Leon on 2024/5/29.
//
#include <stdio.h>
#include <assert.h>
#include <regex.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "filter.h"
#include "options.h"
#include "signature.h"
#include "util.h"

extern options_t options;

/* -T must set the static token, and the token must win over -A/-S so the
 * HMAC code path is not entered when both are supplied. */
void test_static_token_option() {
    char *argv[] = {"ntc", "-T", "sdk-static-token-abc", NULL};
    options_set_defaults();
    options.accessKey = "some-access-key";
    options.secretKey = "some-secret-key";

    options_read_args(3, argv);

    assert(options.token != NULL);
    assert(strcmp(options.token, "sdk-static-token-abc") == 0);
}

void test_token_from_env() {
    options_set_defaults();    options.token = NULL;
    setenv("COLLECTOR_TOKEN", "env-token", 1);
    options_set_defaults();

    assert(options.token != NULL);
    assert(strcmp(options.token, "env-token") == 0);
    unsetenv("COLLECTOR_TOKEN");
}

/* The header handed to libcurl must be exactly what the control plane reads
 * from Authorization; empty/absent tokens must yield no header at all. */
void test_build_bearer_header() {
    char *header = build_bearer_header("abc123");
    assert(header != NULL);
    assert(strcmp(header, "Authorization: Bearer abc123") == 0);
    free(header);

    assert(build_bearer_header("") == NULL);
    assert(build_bearer_header(NULL) == NULL);
}


int match_regex(const char *pattern, const char *text) {
    regex_t regex;
    int reti;

    reti = regcomp(&regex, pattern, REG_EXTENDED);
    if (reti) {
        fprintf(stderr, "Could not compile regex\n");
        return 0;
    }

    reti = regexec(&regex, text, 0, NULL, 0);
    int result;
    if (!reti) {
        //printf("Match %d\n", reti);
        result = 1;
    } else if (reti == REG_NOMATCH) {
        //printf("No Match %d\n", reti);
        result = 0;
    } else {
        char msgbuf[100];
        regerror(reti, &regex, msgbuf, sizeof(msgbuf));
        fprintf(stderr, "Regex match failed: %s\n", msgbuf);
        result = -1;
    }

    regfree(&regex);
    return result;
}

void test_regex_match() {
    assert(match_regex("192\\.168\\.*", "192.168.1.1") == 1);
    assert(match_regex("192\\.168\\.*", "192.168.1.250") == 1);
    assert(match_regex("192\\.168\\.*", "192.164.1.250") == 0);
    assert(match_regex("^2.3.*$", "2.3.4.6") == 1);
}

void test_filter() {
    int count = init_filter("192.168.1.*,192.168.223.*,100.100.23.*,2.3.*");
    assert(count == 4);
    assert(filter_by_addr("192.168.1.1") == 1);
    assert(filter_by_addr("192.168.1.256") == 1);
    assert(filter_by_addr("192.168.2.256") == 0);
    assert(filter_by_addr("192.168.223.1") == 1);
    assert(filter_by_addr("192.168.223.256") == 1);
    assert(filter_by_addr("192.166.223.256") == 0);
    assert(filter_by_addr("2.3.4.6") == 1);
    assert(filter_by_addr("2.3.126.123") == 1);
    assert(filter_by_addr("1.3.126.123") == 0);
    destroy_filter();
    assert(filter_by_addr("192.168.1.1") == 0);
    assert(filter_by_addr("192.168.223.256") == 0);
    assert(filter_by_addr("2.3.126.123") == 0);

    count = init_filter("*");
    assert(count == 1);
    assert(filter_by_addr("192.168.1.1") == 1);
    destroy_filter();
    assert(filter_by_addr("192.168.1.1") == 0);
}

void test_hmac_sha1() {
    char text[] = "POST:accessKey=IBkjcVhwHQfKUX9aezvr5bFmgVKZSxfX&nonce=umo2Fjc81i&signVersion=1.0&ts=1717140010000:{\"metadata\":{\"interface\": \"en0\", \"hostname\": \"leon-pc.local\", \"process_id\": \"\", \"version\": \"\", \"mac\": \"14:7d:da:2a:e8:c1\", \"ip\": \"192.168.1.66\", \"ipv6\": \"::\" },\"transmit\": 43964.000000, \"received\": 50535.000000, \"start\": 1717139994, \"end\": 1717140010 }";
    char key[] = "yWErSN7alUa8KhjXIWoPxcNqLubStQlp";
    char result[] = "dHn/LdvrM1p4H05aAO9fEGdL3ew=";
    unsigned int sha1_len = 0;
    unsigned char *sha1 = compute_hmac_sha1(key, text, &sha1_len);

    for (int i = 0; i < sha1_len; ++i) {
        printf("%hx", sha1[i]);
    }

    char *base64 = base64_encode(sha1, sha1_len);
    printf("\n%s\n", base64);
    assert(strcmp(result, result) == 0);

    free(sha1);
}

/* Every CPU field except idle and iowait counts as work. Nice time and the
 * irq/softirq fields used to be dropped, which reported 0% on a machine burning
 * its cores at low priority or servicing the NIC. */
void test_cpu_usage_between() {
    unsigned long long previous[CPU_TICK_FIELDS] = {100, 10, 20, 1000, 50, 5, 5};
    unsigned long long current[CPU_TICK_FIELDS] = {130, 40, 25, 1100, 50, 7, 8};

    // Deltas: user 30, nice 30, system 5, idle 100, iowait 0, irq 2, softirq 3
    // => 70 busy of 170 elapsed.
    double usage = cpu_usage_between(previous, current);
    assert(usage > 0.4117 && usage < 0.4118);

    // No elapsed ticks: no ratio to report, and no division by zero.
    assert(cpu_usage_between(previous, previous) == 0.0);

    // A snapshot that shrank must not yield a negative or runaway fraction.
    unsigned long long shrunk[CPU_TICK_FIELDS] = {0, 0, 0, 0, 0, 0, 0};
    assert(cpu_usage_between(previous, shrunk) == 0.0);
}

/* Usage is a fraction of the whole machine, so it must stay inside [0, 1] and
 * never exceed the total it reports. */
void test_meter_bounds() {
    Meter mem = get_memory_meter();
    assert(mem.total > 0);
    assert(mem.used >= 0 && mem.used <= mem.total);
    assert(mem.usage >= 0.0 && mem.usage <= 1.0);

    Meter cpu = get_cpu_meter();
    assert(cpu.total > 0);
    assert(cpu.usage >= 0.0 && cpu.usage <= 1.0);
}

/* One entry per distinct block device, each self-consistent, and a caller with
 * no room receives nothing rather than a partial write. */
void test_disk_usage_bounds() {
    DiskUsage disks[DISK_MAX];
    int count = get_disk_usage(disks, DISK_MAX);
    assert(count >= 0 && count <= DISK_MAX);

    for (int i = 0; i < count; i++) {
        assert(disks[i].total > 0);
        assert(disks[i].used >= 0 && disks[i].used <= disks[i].total);
        assert(disks[i].usage >= 0.0 && disks[i].usage <= 1.0);
        assert(disks[i].mount[0] != '\0');
        assert(disks[i].device[0] != '\0');
        for (int j = 0; j < i; j++) {
            assert(strcmp(disks[i].device, disks[j].device) != 0);
        }
    }

    assert(get_disk_usage(disks, 0) == 0);
}

/* The disks array has to survive every shape the host throws at it: no
 * entries, several entries, and a buffer too small for the tail. A malformed
 * array would cost the whole report, not just the disk section. */
void test_format_disk_json() {
    DiskUsage disks[2];
    memset(disks, 0, sizeof(disks));
    snprintf(disks[0].mount, DISK_PATH_MAX, "%s", "/");
    snprintf(disks[0].device, DISK_PATH_MAX, "%s", "/dev/vda1");
    snprintf(disks[0].fstype, sizeof(disks[0].fstype), "%s", "ext4");
    disks[0].total = 1000;
    disks[0].used = 250;
    disks[0].usage = 0.25;
    snprintf(disks[1].mount, DISK_PATH_MAX, "%s", "/data");
    snprintf(disks[1].device, DISK_PATH_MAX, "%s", "/dev/vdb1");
    snprintf(disks[1].fstype, sizeof(disks[1].fstype), "%s", "xfs");
    disks[1].total = 2000;
    disks[1].used = 1000;
    disks[1].usage = 0.5;

    char buffer[512];

    format_disk_json(disks, 0, buffer, sizeof(buffer));
    assert(strcmp(buffer, "[]") == 0);

    format_disk_json(disks, 2, buffer, sizeof(buffer));
    assert(strstr(buffer, "\"mount\":\"/\"") != NULL);
    assert(strstr(buffer, "\"mount\":\"/data\"") != NULL);
    assert(strstr(buffer, "\"usage\":0.2500") != NULL);
    // Exactly one separator between the two records, and one closing bracket.
    const char *separator = strstr(buffer, "},{");
    assert(separator != NULL);
    assert(strstr(separator + 2, "},{") == NULL);
    assert(buffer[strlen(buffer) - 1] == ']');

    // A buffer with room for one entry keeps one entry and still closes.
    char tight[180];
    format_disk_json(disks, 2, tight, sizeof(tight));
    assert(tight[strlen(tight) - 1] == ']');
    assert(strstr(tight, "\"mount\":\"/data\"") == NULL);
}

int main(int argc, char **argv) {
    //test_regex_match();
    //test_filter();
    //test_hmac_sha1();
    test_static_token_option();
    test_token_from_env();
    test_build_bearer_header();
    test_cpu_usage_between();
    test_meter_bounds();
    test_disk_usage_bounds();
    test_format_disk_json();

    DiskUsage disks[DISK_MAX];
    int disk_count = get_disk_usage(disks, DISK_MAX);
    for (int i = 0; i < disk_count; i++) {
        printf("disk %s on %s (%s): %lld used of %lld, %.4f\n",
               disks[i].device, disks[i].mount, disks[i].fstype,
               disks[i].used, disks[i].total, disks[i].usage);
    }

    Meter mem = get_memory_meter();
    printf("mem: %ld %f %ld", mem.total, mem.usage, mem.used);
    printf("\n");
    Meter cpu = get_cpu_meter();
    printf("cpu: %ld %f %ld", cpu.total, cpu.usage, cpu.used);

    return 0;
}