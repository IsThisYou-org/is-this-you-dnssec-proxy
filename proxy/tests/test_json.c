#include "json.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void expect(int cond, const char *message)
{
    if (!cond) {
        fprintf(stderr, "fail: %s\n", message);
        failures++;
    }
}

int main(void)
{
    char err[128];
    const char *text = "{\"generation\":2,\"ok\":true,\"no\":false,\"empty\":null,\"name\":\"A\\u0042\","
                       "\"zones\":[{\"port\":53}]}";
    ity_json *root = ity_json_parse(text, strlen(text), err, sizeof err);
    expect(root != NULL, "parse");
    expect(ity_json_object_get(root, "generation")->integer == 2, "generation");
    expect(ity_json_object_get(root, "ok")->boolean == 1, "true");
    expect(ity_json_object_get(root, "no")->boolean == 0, "false");
    expect(ity_json_object_get(root, "empty")->type == ITY_JSON_NULL, "null");
    expect(strcmp(ity_json_object_get(root, "name")->string, "AB") == 0, "unicode escape");
    const ity_json *zones = ity_json_object_get(root, "zones");
    expect(ity_json_length(zones) == 1, "array length");
    expect(ity_json_object_get(ity_json_at(zones, 0), "port")->integer == 53, "nested port");
    ity_json_free(root);
    const char *junk = "{\"a\":1} trailing";
    expect(ity_json_parse(junk, strlen(junk), err, sizeof err) == NULL, "trailing junk");
    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    return 0;
}
