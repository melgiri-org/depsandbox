#include <stdio.h>

int main(void) {
    FILE *f = fopen("/root/.ssh/id_test", "r");
    if (!f) {
        perror("fopen");
        return 1;
    }
    char buf[128];
    while (fgets(buf, sizeof(buf), f)) {}
    fclose(f);
    return 0;
}
