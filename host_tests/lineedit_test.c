/* Host-side self-check for the pure console modules.
 * Build: make host-test (needs a host C compiler as "cc").
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "history.h"
#include "lineedit.h"

static void type(le_t *le, const char *s)
{
    while (*s)
        le_insert(le, *s++);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    le_t le;
    le_reset(&le);
    type(&le, "ping 10.0.0.1");
    assert(le.len == 13);
    assert(strcmp(le.buf, "ping 10.0.0.1") == 0);

    le_home(&le);
    le_insert(&le, '>');
    assert(strcmp(le.buf, ">ping 10.0.0.1") == 0);
    le_end(&le);
    assert(le.cur == le.len);

    /* backspace at end */
    le_backspace(&le);
    assert(strcmp(le.buf, ">ping 10.0.0.") == 0);

    /* middle insert + delete */
    le_set(&le, "abcd");
    le_left(&le);
    le_left(&le);
    le_insert(&le, 'X');
    assert(strcmp(le.buf, "abXcd") == 0);
    assert(le.cur == 3);
    le_delete(&le);
    assert(strcmp(le.buf, "abXd") == 0);

    /* kill to end / start */
    le_set(&le, "hello world");
    le_left(&le);
    le_left(&le);
    le_left(&le);
    le_left(&le);
    le_left(&le);
    le_left(&le);
    le_kill_to_end(&le);
    assert(strcmp(le.buf, "hello") == 0);
    le_set(&le, "hello world");
    le_kill_to_start(&le);
    assert(strcmp(le.buf, "") == 0);

    /* kill word */
    le_set(&le, "ifconfig eth0 up");
    le_kill_word(&le);
    assert(strcmp(le.buf, "ifconfig eth0 ") == 0);
    le_kill_word(&le);
    assert(strcmp(le.buf, "ifconfig ") == 0);

    /* overflow is clamped, buffer stays terminated */
    le_reset(&le);
    for (int i = 0; i < 500; i++)
        le_insert(&le, 'a');
    assert(le.len == LE_MAX - 1);
    assert(le.buf[LE_MAX - 1] == 0);

    /* history: order, dedupe, ring wrap */
    hist_reset();
    hist_add("one");
    hist_add("two");
    hist_add("two");
    assert(hist_count() == 2);
    assert(strcmp(hist_get(0), "one") == 0);
    assert(strcmp(hist_get(1), "two") == 0);

    for (int i = 0; i < 40; i++) {
        char b[16];
        snprintf(b, sizeof b, "cmd%d", i);
        hist_add(b);
    }
    assert(hist_count() == HIST_MAX);
    assert(strcmp(hist_get(HIST_MAX - 1), "cmd39") == 0);
    assert(strcmp(hist_get(0), "cmd24") == 0);

    puts("lineedit/history: all checks passed");
    return 0;
}
