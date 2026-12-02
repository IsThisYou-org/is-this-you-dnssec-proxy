#ifndef ITY_JSON_H
#define ITY_JSON_H

#include <stddef.h>

/* A small JSON reader for the config document the head end sends.
 * Object members and array elements are a linked list. For an object,
 * each node is one member: key is the name and the node itself is the value.
 */

typedef enum {
    ITY_JSON_NULL = 0,
    ITY_JSON_BOOL,
    ITY_JSON_INT,
    ITY_JSON_STR,
    ITY_JSON_ARR,
    ITY_JSON_OBJ
} ity_jtype;

typedef struct ity_json {
    ity_jtype type;
    int boolean;
    long long integer;
    char *string;
    char *key;
    struct ity_json *child;
    struct ity_json *next;
} ity_json;

ity_json *ity_json_parse(const char *text, size_t length, char *err, size_t errlen);
void ity_json_free(ity_json *value);
const ity_json *ity_json_object_get(const ity_json *object, const char *key);
size_t ity_json_length(const ity_json *value);
const ity_json *ity_json_at(const ity_json *value, size_t index);

#endif
