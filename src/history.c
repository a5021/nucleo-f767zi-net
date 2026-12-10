#include "history.h"
#include "util.h"

static char ring[HIST_MAX][HIST_LEN];
static int count;
static int head; /* next slot to write */

void hist_reset(void)
{
    count = 0;
    head = 0;
}

void hist_add(const char *line)
{
    if (!line || !*line)
        return;
    if (count > 0) {
        int last = (head + HIST_MAX - 1) % HIST_MAX;
        if (strcmp(ring[last], line) == 0)
            return;
    }
    strncpy(ring[head], line, HIST_LEN - 1);
    ring[head][HIST_LEN - 1] = 0;
    head = (head + 1) % HIST_MAX;
    if (count < HIST_MAX)
        count++;
}

int hist_count(void)
{
    return count;
}

const char *hist_get(int idx)
{
    if (idx < 0 || idx >= count)
        return 0;
    int first = (head + HIST_MAX - count) % HIST_MAX;
    return ring[(first + idx) % HIST_MAX];
}
