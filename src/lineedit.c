#include "lineedit.h"
#include "util.h"

void le_reset(le_t *le)
{
    le->len = 0;
    le->cur = 0;
    le->buf[0] = 0;
}

void le_set(le_t *le, const char *s)
{
    le_reset(le);
    while (*s && le->len < LE_MAX - 1) {
        le->buf[le->len++] = *s++;
    }
    le->buf[le->len] = 0;
    le->cur = le->len;
}

static void make_room(le_t *le, int at)
{
    for (int i = le->len; i > at; i--)
        le->buf[i] = le->buf[i - 1];
}

void le_insert(le_t *le, char c)
{
    if (le->len >= LE_MAX - 1)
        return;
    make_room(le, le->cur);
    le->buf[le->cur++] = c;
    le->len++;
    le->buf[le->len] = 0;
}

void le_backspace(le_t *le)
{
    if (le->cur == 0)
        return;
    for (int i = le->cur - 1; i < le->len - 1; i++)
        le->buf[i] = le->buf[i + 1];
    le->cur--;
    le->len--;
    le->buf[le->len] = 0;
}

void le_delete(le_t *le)
{
    if (le->cur >= le->len)
        return;
    for (int i = le->cur; i < le->len - 1; i++)
        le->buf[i] = le->buf[i + 1];
    le->len--;
    le->buf[le->len] = 0;
}

void le_left(le_t *le)
{
    if (le->cur > 0)
        le->cur--;
}

void le_right(le_t *le)
{
    if (le->cur < le->len)
        le->cur++;
}

void le_home(le_t *le)
{
    le->cur = 0;
}

void le_end(le_t *le)
{
    le->cur = le->len;
}

void le_kill_to_end(le_t *le)
{
    le->len = le->cur;
    le->buf[le->len] = 0;
}

void le_kill_to_start(le_t *le)
{
    for (int i = 0; i < le->len - le->cur; i++)
        le->buf[i] = le->buf[le->cur + i];
    le->len -= le->cur;
    le->cur = 0;
    le->buf[le->len] = 0;
}

static int is_word_char(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == '.';
}

void le_kill_word(le_t *le)
{
    int i = le->cur;
    while (i > 0 && !is_word_char(le->buf[i - 1]))
        i--;
    while (i > 0 && is_word_char(le->buf[i - 1]))
        i--;
    int n = le->cur - i;
    for (int j = i; j + n < le->len; j++)
        le->buf[j] = le->buf[j + n];
    le->len -= n;
    le->cur = i;
    le->buf[le->len] = 0;
}
