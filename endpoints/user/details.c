#include <types.h>
#include <cjson/cJSON.h>
#include <sqlite3.h>
#include <globals.h>
#include <stdlib.h>
#include <string.h>
#include <handlers.h>
#include <request.h>
#include <helpers.h>
#include <errors.h>

int OnGetUserDetailsEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
                             cJSON* responsebuild, Connection* con) {
    // TODO add security here for later
    char* name =
        cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "name"));
    if (!name) {
        return YAMP_MALFORMED_REQUEST;
    }

    cJSON* details;
    CreateUserJSONFromUsername(name, &details);
    cJSON_AddItemToObject(responsepayload, "user", details);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterGetUserDetailsEndpoint(void) {
    EndpointHandler h = {.endpoint = "GetUserDetails",
                         .cb = OnGetUserDetailsEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}