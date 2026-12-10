#include "bsp.h"
#include "cmd.h"
#include "console.h"
#include "history.h"
#include "lineedit.h"
#include "util.h"

#define PROMPT "f767> "

static le_t le;
static int hist_pos = -1;
static char saved[LE_MAX];
static int last_was_cr;
static int esc_state;
static int comp_armed;

static void redraw(void)
{
    uart_puts("\r\033[K" PROMPT);
    for (int i = 0; i < le.len; i++)
        uart_putc(le.buf[i]);
    int back = le.len - le.cur;
    if (back > 0)
        uart_printf("\033[%dD", back);
}

void console_prompt(void)
{
    uart_puts(PROMPT);
    le_reset(&le);
    hist_pos = -1;
    comp_armed = 0;
}

static void execute_line(void)
{
    char line[LE_MAX];
    strncpy(line, le.buf, sizeof line);
    line[sizeof line - 1] = 0;
    uart_puts("\r\n");

    if (line[0]) {
        hist_add(line);
        char *argv[8];
        int argc = 0;
        char *p = line;
        while (*p && argc < 8) {
            while (*p == ' ')
                p++;
            if (!*p)
                break;
            argv[argc++] = p;
            while (*p && *p != ' ')
                p++;
            if (*p)
                *p++ = 0;
        }
        const cmd_t *c = argc ? cmd_find(argv[0]) : 0;
        if (c)
            (void)c->fn(argc, argv);
        else if (argc)
            uart_printf("%s: command not found (try 'help')\r\n", argv[0]);
    }
    console_prompt();
}

static int common_prefix_len(const char **cand, int n)
{
    int len = (int)strlen(cand[0]);
    for (int i = 1; i < n; i++) {
        int j = 0;
        while (j < len && cand[i][j] && cand[i][j] == cand[0][j])
            j++;
        if (j < len)
            len = j;
    }
    return len;
}

static void complete(void)
{
    int start = 0;
    for (int i = le.cur; i > 0; i--) {
        if (le.buf[i - 1] == ' ') {
            start = i;
            break;
        }
    }
    const char *prefix = le.buf + start;
    int plen = le.cur - start;
    int cmd_ctx = (start == 0);

    if (!cmd_ctx) {
        /* arguments: completion added with the network commands */
        comp_armed = 0;
        return;
    }

    const char *cand[32];
    int n = 0;
    for (unsigned i = 0; i < cmd_table_len && n < 32; i++)
        if (strncmp(cmd_table[i].name, prefix, (size_t)plen) == 0)
            cand[n++] = cmd_table[i].name;

    if (n == 0) {
        comp_armed = 0;
        return;
    }
    if (n == 1) {
        const char *s = cand[0] + plen;
        while (*s)
            le_insert(&le, *s++);
        le_insert(&le, ' ');
        comp_armed = 0;
        redraw();
        return;
    }
    int cp = common_prefix_len(cand, n);
    if (cp > plen) {
        for (int i = plen; i < cp; i++)
            le_insert(&le, cand[0][i]);
        comp_armed = 0;
        redraw();
        return;
    }
    if (!comp_armed) {
        comp_armed = 1;
        return;
    }
    uart_puts("\r\n");
    for (int i = 0; i < n; i++)
        uart_printf("%s%s", cand[i], i + 1 < n ? "  " : "\r\n");
    redraw();
    comp_armed = 0;
}

static void hist_prev(void)
{
    if (hist_count() == 0)
        return;
    if (hist_pos < 0) {
        strncpy(saved, le.buf, sizeof saved);
        saved[sizeof saved - 1] = 0;
        hist_pos = hist_count();
    }
    if (hist_pos > 0)
        hist_pos--;
    le_set(&le, hist_get(hist_pos));
    redraw();
}

static void hist_next(void)
{
    if (hist_pos < 0)
        return;
    hist_pos++;
    if (hist_pos >= hist_count()) {
        hist_pos = -1;
        le_set(&le, saved);
    } else {
        le_set(&le, hist_get(hist_pos));
    }
    redraw();
}

static void handle_escape(int c)
{
    if (esc_state == 1) {
        if (c == '[') {
            esc_state = 2;
            return;
        }
        if (c == 'O') {
            esc_state = 3;
            return;
        }
        esc_state = 0;
        return;
    }
    if (esc_state == 2) {
        esc_state = 0;
        switch (c) {
        case 'A':
            hist_prev();
            break;
        case 'B':
            hist_next();
            break;
        case 'C':
            le_right(&le);
            redraw();
            break;
        case 'D':
            le_left(&le);
            redraw();
            break;
        case 'H':
            le_home(&le);
            redraw();
            break;
        case 'F':
            le_end(&le);
            redraw();
            break;
        case '3':
            esc_state = 4;
            break;
        default:
            break;
        }
        return;
    }
    if (esc_state == 3) {
        esc_state = 0;
        if (c == 'H') {
            le_home(&le);
            redraw();
        } else if (c == 'F') {
            le_end(&le);
            redraw();
        }
        return;
    }
    if (esc_state == 4) {
        esc_state = 0;
        if (c == '~') {
            le_delete(&le);
            redraw();
        }
    }
}

static void handle_key(int c)
{
    if (esc_state) {
        handle_escape(c);
        return;
    }
    if (c != '\t')
        comp_armed = 0;

    switch (c) {
    case '\r':
        last_was_cr = 1;
        execute_line();
        return;
    case '\n':
        if (last_was_cr) {
            last_was_cr = 0;
            return;
        }
        execute_line();
        return;
    case 0x1B:
        esc_state = 1;
        last_was_cr = 0;
        return;
    case 0x7F:
    case 0x08:
        le_backspace(&le);
        redraw();
        break;
    case 0x09:
        complete();
        last_was_cr = 0;
        return;
    case 0x01:
        le_home(&le);
        redraw();
        break;
    case 0x05:
        le_end(&le);
        redraw();
        break;
    case 0x0B:
        le_kill_to_end(&le);
        redraw();
        break;
    case 0x15:
        le_kill_to_start(&le);
        redraw();
        break;
    case 0x17:
        le_kill_word(&le);
        redraw();
        break;
    case 0x0C:
        uart_puts("\033[2J\033[H");
        redraw();
        break;
    case 0x03:
        uart_puts("^C\r\n");
        console_prompt();
        break;
    default:
        if (c >= 0x20 && c <= 0x7E) {
            le_insert(&le, (char)c);
            redraw();
        }
        break;
    }
    last_was_cr = 0;
}

void console_init(void)
{
    hist_reset();
    console_prompt();
}

void console_poll(void)
{
    int c;
    while ((c = uart_getc()) >= 0)
        handle_key(c);
}
