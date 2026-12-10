#include <stdint.h>
#include "util.h"

void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = dst;
    while (n--)
        *d++ = (uint8_t)c;
    return dst;
}

void *memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    while (n--)
        *d++ = *s++;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    if (d < s) {
        while (n--)
            *d++ = *s++;
    } else {
        d += n;
        s += n;
        while (n--)
            *--d = *--s;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = a, *y = b;
    for (; n; n--, x++, y++)
        if (*x != *y)
            return *x - *y;
    return 0;
}

size_t strlen(const char *s)
{
    const char *p = s;
    while (*p)
        p++;
    return (size_t)(p - s);
}

int strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n)
{
    while (n && *a && *a == *b) {
        a++;
        b++;
        n--;
    }
    if (!n)
        return 0;
    return (unsigned char)*a - (unsigned char)*b;
}

char *strncpy(char *dst, const char *src, size_t n)
{
    char *d = dst;
    while (n && *src) {
        *d++ = *src++;
        n--;
    }
    while (n--)
        *d++ = 0;
    return dst;
}

char *strchr(const char *s, int c)
{
    for (;; s++) {
        if (*s == (char)c)
            return (char *)s;
        if (!*s)
            return NULL;
    }
}

int atoi(const char *s)
{
    int sign = 1, v = 0;
    while (*s == ' ')
        s++;
    if (*s == '-') {
        sign = -1;
        s++;
    } else if (*s == '+') {
        s++;
    }
    while (*s >= '0' && *s <= '9')
        v = v * 10 + (*s++ - '0');
    return v * sign;
}

static void put_pad(char *buf, size_t size, size_t *pos, char c, int width)
{
    while (width-- > 0 && *pos < size - 1)
        buf[(*pos)++] = c;
}

static void put_uint(char *buf, size_t size, size_t *pos, uint32_t v, int base,
                     int width, int zero, int upper, int left)
{
    static const char lo[] = "0123456789abcdef";
    static const char up[] = "0123456789ABCDEF";
    const char *digits = upper ? up : lo;
    char tmp[12];
    int n = 0;
    do {
        tmp[n++] = digits[v % (uint32_t)base];
        v /= (uint32_t)base;
    } while (v);
    int pad = width - n;
    if (!left)
        put_pad(buf, size, pos, zero ? '0' : ' ', pad);
    for (int i = n - 1; i >= 0; i--)
        if (*pos < size - 1)
            buf[(*pos)++] = tmp[i];
    if (left)
        put_pad(buf, size, pos, ' ', pad);
}

int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap)
{
    size_t pos = 0;
    if (!size)
        return 0;

    while (*fmt) {
        if (*fmt != '%') {
            if (pos < size - 1)
                buf[pos++] = *fmt;
            fmt++;
            continue;
        }
        fmt++;
        int zero = 0, width = 0, left = 0;
        for (;;) {
            if (*fmt == '0') {
                zero = 1;
                fmt++;
            } else if (*fmt == '-') {
                left = 1;
                fmt++;
            } else {
                break;
            }
        }
        while (*fmt >= '0' && *fmt <= '9')
            width = width * 10 + (*fmt++ - '0');
        if (*fmt == 'l' || *fmt == 'z')
            fmt++;
        switch (*fmt) {
        case 'd':
        case 'i': {
            int32_t v = va_arg(ap, int32_t);
            if (v < 0) {
                if (pos < size - 1)
                    buf[pos++] = '-';
                put_uint(buf, size, &pos, (uint32_t)(-v), 10, width - 1, zero, 0, left);
            } else {
                put_uint(buf, size, &pos, (uint32_t)v, 10, width, zero, 0, left);
            }
            break;
        }
        case 'u':
            put_uint(buf, size, &pos, va_arg(ap, uint32_t), 10, width, zero, 0, left);
            break;
        case 'x':
            put_uint(buf, size, &pos, va_arg(ap, uint32_t), 16, width, zero, 0, left);
            break;
        case 'X':
            put_uint(buf, size, &pos, va_arg(ap, uint32_t), 16, width, zero, 1, left);
            break;
        case 'p':
            put_pad(buf, size, &pos, ' ', width - 8);
            put_uint(buf, size, &pos, (uint32_t)(uintptr_t)va_arg(ap, void *), 16, 8, 1, 0, 0);
            break;
        case 'c':
            if (pos < size - 1)
                buf[pos++] = (char)va_arg(ap, int);
            break;
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s)
                s = "(null)";
            int len = (int)strlen(s);
            if (!left)
                put_pad(buf, size, &pos, ' ', width - len);
            while (*s && pos < size - 1)
                buf[pos++] = *s++;
            if (left)
                put_pad(buf, size, &pos, ' ', width - len);
            break;
        }
        case '%':
            if (pos < size - 1)
                buf[pos++] = '%';
            break;
        default:
            if (*fmt && pos < size - 1)
                buf[pos++] = *fmt;
            break;
        }
        if (*fmt)
            fmt++;
    }
    buf[pos] = 0;
    return (int)pos;
}

int snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n;
}
