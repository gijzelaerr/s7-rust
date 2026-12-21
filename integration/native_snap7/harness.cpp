/* Native Snap7 side of integration/snap7_compat.py.
   snap7-harness server PORT   serve Snap7's server on PORT (the areas of snap7_side.cpp) until stdin closes
   snap7-harness client PORT   run Snap7's client against the server on PORT: one line per check,
                               "<operation>\t<result>", where "OK" means it succeeded and the bytes read back are
                               the ones written */
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
typedef void (*report_fn)(const char *op, const char *result);
void snap7_client_suite(uint16_t, report_fn);
int snap7_server_start(uint16_t);
void snap7_server_stop(void);
}

static void report(const char *op, const char *result) {
    printf("%s\t%s\n", op, result);
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: snap7-harness server|client PORT\n");
        return 2;
    }
    uint16_t port = (uint16_t)atoi(argv[2]);
    if (!strcmp(argv[1], "server")) {
        if (snap7_server_start(port) != 0) return 1;
        printf("PORT %u\n", port);
        fflush(stdout);
        while (getchar() != EOF) {
        }
        snap7_server_stop();
        return 0;
    }
    snap7_client_suite(port, report);
    return 0;
}
