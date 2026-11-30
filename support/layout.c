/* 合成标签程序。从给定素材生成一套标签和内部排版日志。 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int build(const char *directory, const char *name, const char *value) {
    char path[4096];
    if (snprintf(path, sizeof path, "%s/%s", directory, name) >= (int)sizeof path) {
        return -1;
    }
    FILE *file = fopen(path, "w");
    if (!file) {
        return -1;
    }
    int written = fprintf(file, "%s\n", value);
    return fclose(file) == 0 && written >= 0 ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) {
        fprintf(stderr, "用法：layout 素材文本 成品目录 [延迟毫秒]\n");
        return 2;
    }
    FILE *material = fopen(argv[1], "r");
    char label[512];
    if (!material) {
        perror("无法打开素材");
        return 3;
    }
    char *line = fgets(label, sizeof label, material);
    fclose(material);
    if (!line) {
        return 3;
    }
    label[strcspn(label, "\n")] = 0;
    if (build(argv[2], "preview.txt", label) < 0 || build(argv[2], "layout.log", "合成排版完成") < 0) {
        return 4;
    }
    if (argc == 4) {
        char *end;
        errno = 0;
        long ms = strtol(argv[3], &end, 10);
        if (errno || end == argv[3] || *end || ms < 1 || ms > 30000) {
            return 2;
        }
        pid_t child = fork();
        if (child < 0) {
            return 5;
        }
        if (child) {
            return 0;
        }
        struct timespec interval = {ms / 1000, (ms % 1000) * 1000000};
        while (nanosleep(&interval, &interval) < 0 && errno == EINTR) {
        }
    }
    return build(argv[2], "label.txt", label) == 0 ? 0 : 4;
}
