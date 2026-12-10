#ifndef HISTORY_H
#define HISTORY_H

#define HIST_MAX 16
#define HIST_LEN 128

void hist_reset(void);
void hist_add(const char *line);
int hist_count(void);
const char *hist_get(int idx); /* 0 = oldest */

#endif
