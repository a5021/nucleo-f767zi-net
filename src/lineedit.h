#ifndef LINEEDIT_H
#define LINEEDIT_H

#define LE_MAX 128

typedef struct {
    char buf[LE_MAX];
    int len;
    int cur;
} le_t;

void le_reset(le_t *le);
void le_insert(le_t *le, char c);
void le_backspace(le_t *le);
void le_delete(le_t *le);
void le_left(le_t *le);
void le_right(le_t *le);
void le_home(le_t *le);
void le_end(le_t *le);
void le_kill_to_end(le_t *le);
void le_kill_to_start(le_t *le);
void le_kill_word(le_t *le);
void le_set(le_t *le, const char *s);

#endif
