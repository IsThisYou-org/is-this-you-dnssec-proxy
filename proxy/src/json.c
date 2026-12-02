#include "json.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *p;
    const char *end;
    int depth;
    char err[160];
} parser;

static void fail(parser *ps, const char *message)
{
    if (ps->err[0] == '\0')
        snprintf(ps->err, sizeof ps->err, "%s", message);
}

static void skip(parser *ps)
{
    while (ps->p < ps->end) {
        char c = *ps->p;
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            break;
        ps->p++;
    }
}

static ity_json *make(ity_jtype type)
{
    ity_json *value = calloc(1, sizeof *value);
    if (value)
        value->type = type;
    return value;
}

static ity_json *parse_value(parser *ps);

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static char *parse_string(parser *ps)
{
    if (ps->p >= ps->end || *ps->p != '"') {
        fail(ps, "expected a string");
        return NULL;
    }
    ps->p++;
    size_t cap = (size_t)(ps->end - ps->p) + 1;
    char *out = malloc(cap + 1);
    if (!out) {
        fail(ps, "out of memory");
        return NULL;
    }
    size_t n = 0;
    while (ps->p < ps->end) {
        unsigned char c = (unsigned char)*ps->p++;
        if (c == '"') {
            out[n] = '\0';
            return out;
        }
        if (c < 0x20) {
            fail(ps, "raw control character in string");
            free(out);
            return NULL;
        }
        if (c != '\\') {
            out[n++] = (char)c;
            continue;
        }
        if (ps->p >= ps->end) {
            fail(ps, "truncated escape");
            free(out);
            return NULL;
        }
        char e = *ps->p++;
        char decoded = 0;
        switch (e) {
        case '"':
        case '\\':
        case '/':
            decoded = e;
            break;
        case 'b':
            decoded = '\b';
            break;
        case 'f':
            decoded = '\f';
            break;
        case 'n':
            decoded = '\n';
            break;
        case 'r':
            decoded = '\r';
            break;
        case 't':
            decoded = '\t';
            break;
        case 'u': {
            if (ps->end - ps->p < 4) {
                fail(ps, "truncated unicode escape");
                free(out);
                return NULL;
            }
            int code = 0;
            for (int i = 0; i < 4; i++) {
                int h = hex_value(*ps->p++);
                if (h < 0) {
                    fail(ps, "bad unicode escape");
                    free(out);
                    return NULL;
                }
                code = (code << 4) | h;
            }
            if (code >= 0xD800 && code <= 0xDFFF) {
                fail(ps, "unicode surrogate is not accepted");
                free(out);
                return NULL;
            }
            if (code < 0x80) {
                out[n++] = (char)code;
            } else if (code < 0x800) {
                out[n++] = (char)(0xC0 | (code >> 6));
                out[n++] = (char)(0x80 | (code & 0x3F));
            } else {
                out[n++] = (char)(0xE0 | (code >> 12));
                out[n++] = (char)(0x80 | ((code >> 6) & 0x3F));
                out[n++] = (char)(0x80 | (code & 0x3F));
            }
            continue;
        }
        default:
            fail(ps, "unknown string escape");
            free(out);
            return NULL;
        }
        out[n++] = decoded;
    }
    fail(ps, "unterminated string");
    free(out);
    return NULL;
}

static ity_json *parse_number(parser *ps)
{
    int negative = 0;
    if (ps->p < ps->end && *ps->p == '-') {
        negative = 1;
        ps->p++;
    }
    if (ps->p >= ps->end || !isdigit((unsigned char)*ps->p)) {
        fail(ps, "expected a number");
        return NULL;
    }
    if (*ps->p == '0' && ps->p + 1 < ps->end && isdigit((unsigned char)ps->p[1])) {
        fail(ps, "leading zero in number");
        return NULL;
    }
    unsigned long long value = 0;
    while (ps->p < ps->end && isdigit((unsigned char)*ps->p)) {
        int digit = *ps->p - '0';
        if (value > (unsigned long long)LLONG_MAX / 10) {
            fail(ps, "number is too large");
            return NULL;
        }
        value = value * 10 + (unsigned)digit;
        ps->p++;
    }
    if (ps->p < ps->end && (*ps->p == '.' || *ps->p == 'e' || *ps->p == 'E')) {
        fail(ps, "only integers are accepted");
        return NULL;
    }
    ity_json *node = make(ITY_JSON_INT);
    if (!node) {
        fail(ps, "out of memory");
        return NULL;
    }
    if (negative) {
        if (value > (unsigned long long)LLONG_MAX + 1ULL) {
            fail(ps, "number is too large");
            free(node);
            return NULL;
        }
        node->integer = value == (unsigned long long)LLONG_MAX + 1ULL ? LLONG_MIN : -(long long)value;
    } else {
        if (value > (unsigned long long)LLONG_MAX) {
            fail(ps, "number is too large");
            free(node);
            return NULL;
        }
        node->integer = (long long)value;
    }
    return node;
}

static ity_json *parse_array(parser *ps)
{
    ps->p++;
    ity_json *node = make(ITY_JSON_ARR);
    if (!node) {
        fail(ps, "out of memory");
        return NULL;
    }
    ity_json **tail = &node->child;
    skip(ps);
    if (ps->p < ps->end && *ps->p == ']') {
        ps->p++;
        return node;
    }
    for (;;) {
        ity_json *item = parse_value(ps);
        if (!item) {
            ity_json_free(node);
            return NULL;
        }
        *tail = item;
        tail = &item->next;
        skip(ps);
        if (ps->p >= ps->end) {
            fail(ps, "unterminated array");
            ity_json_free(node);
            return NULL;
        }
        if (*ps->p == ',') {
            ps->p++;
            continue;
        }
        if (*ps->p == ']') {
            ps->p++;
            return node;
        }
        fail(ps, "expected ',' or ']'");
        ity_json_free(node);
        return NULL;
    }
}

static ity_json *parse_object(parser *ps)
{
    ps->p++;
    ity_json *node = make(ITY_JSON_OBJ);
    if (!node) {
        fail(ps, "out of memory");
        return NULL;
    }
    ity_json **tail = &node->child;
    skip(ps);
    if (ps->p < ps->end && *ps->p == '}') {
        ps->p++;
        return node;
    }
    for (;;) {
        skip(ps);
        char *key = parse_string(ps);
        if (!key) {
            ity_json_free(node);
            return NULL;
        }
        skip(ps);
        if (ps->p >= ps->end || *ps->p != ':') {
            fail(ps, "expected ':'");
            free(key);
            ity_json_free(node);
            return NULL;
        }
        ps->p++;
        ity_json *item = parse_value(ps);
        if (!item) {
            free(key);
            ity_json_free(node);
            return NULL;
        }
        item->key = key;
        *tail = item;
        tail = &item->next;
        skip(ps);
        if (ps->p >= ps->end) {
            fail(ps, "unterminated object");
            ity_json_free(node);
            return NULL;
        }
        if (*ps->p == ',') {
            ps->p++;
            continue;
        }
        if (*ps->p == '}') {
            ps->p++;
            return node;
        }
        fail(ps, "expected ',' or '}'");
        ity_json_free(node);
        return NULL;
    }
}

static ity_json *parse_value(parser *ps)
{
    skip(ps);
    if (ps->p >= ps->end) {
        fail(ps, "unexpected end");
        return NULL;
    }
    if (ps->depth > 16) {
        fail(ps, "document is nested too deeply");
        return NULL;
    }
    char c = *ps->p;
    if (c == '"') {
        char *text = parse_string(ps);
        if (!text)
            return NULL;
        ity_json *node = make(ITY_JSON_STR);
        if (!node) {
            free(text);
            fail(ps, "out of memory");
            return NULL;
        }
        node->string = text;
        return node;
    }
    if (c == '{') {
        ps->depth++;
        ity_json *node = parse_object(ps);
        ps->depth--;
        return node;
    }
    if (c == '[') {
        ps->depth++;
        ity_json *node = parse_array(ps);
        ps->depth--;
        return node;
    }
    if (c == 't' && ps->end - ps->p >= 4 && memcmp(ps->p, "true", 4) == 0) {
        ps->p += 4;
        ity_json *node = make(ITY_JSON_BOOL);
        if (node)
            node->boolean = 1;
        return node;
    }
    if (c == 'f' && ps->end - ps->p >= 5 && memcmp(ps->p, "false", 5) == 0) {
        ps->p += 5;
        return make(ITY_JSON_BOOL);
    }
    if (c == 'n' && ps->end - ps->p >= 4 && memcmp(ps->p, "null", 4) == 0) {
        ps->p += 4;
        return make(ITY_JSON_NULL);
    }
    if (c == '-' || isdigit((unsigned char)c))
        return parse_number(ps);
    fail(ps, "unexpected token");
    return NULL;
}

ity_json *ity_json_parse(const char *text, size_t length, char *err, size_t errlen)
{
    parser ps = {.p = text, .end = text + length, .depth = 0, .err = {0}};
    ity_json *value = parse_value(&ps);
    if (value) {
        skip(&ps);
        if (ps.p != ps.end) {
            fail(&ps, "trailing data");
            ity_json_free(value);
            value = NULL;
        }
    }
    if (!value && err && errlen)
        snprintf(err, errlen, "%s", ps.err[0] ? ps.err : "invalid json");
    return value;
}

void ity_json_free(ity_json *value)
{
    if (!value)
        return;
    ity_json_free(value->child);
    ity_json_free(value->next);
    free(value->string);
    free(value->key);
    free(value);
}

const ity_json *ity_json_object_get(const ity_json *object, const char *key)
{
    if (!object || object->type != ITY_JSON_OBJ)
        return NULL;
    for (const ity_json *item = object->child; item; item = item->next) {
        if (item->key && strcmp(item->key, key) == 0)
            return item;
    }
    return NULL;
}

size_t ity_json_length(const ity_json *value)
{
    size_t n = 0;
    if (!value)
        return 0;
    for (const ity_json *item = value->child; item; item = item->next)
        n++;
    return n;
}

const ity_json *ity_json_at(const ity_json *value, size_t index)
{
    if (!value)
        return NULL;
    size_t n = 0;
    for (const ity_json *item = value->child; item; item = item->next, n++) {
        if (n == index)
            return item;
    }
    return NULL;
}
