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

int OnGetSpaceDetailsEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
                              cJSON* responsebuild, Connection* con) {
    // TODO also add security
    char* space =
        cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
    if (!space) {
        return YAMP_MALFORMED_REQUEST;
    }

    cJSON* details = CreateSpaceJSONFromID(space);
    if (!details) {
        return YAMP_NO_SUCH_OBJECT;
    }
    cJSON_AddItemToObject(responsepayload, "space", details);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterGetSpaceDetailsEndpoint(void) {
    EndpointHandler h = {.endpoint = "GetSpaceDetails",
                         .cb = OnGetSpaceDetailsEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}