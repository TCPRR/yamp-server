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

int OnListSpaceMembersEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
                               cJSON* responsebuild, Connection* con) {
    UserSession* usrses = FindSessionByConnection(con);
    YampUser* usr = usrses->user;

    char* space =
        cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
    if (!space) {
        return YAMP_MALFORMED_REQUEST;
    }
    if (!IsInSpaceViaUserID(usr->id, space)) {
        return YAMP_FORBIDDEN;
    }

    cJSON* tmp = ListSpaceMembersJSONFromID(space);
    cJSON_AddItemToObject(responsepayload, "space_members", tmp);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterListSpaceMembersEndpoint(void) {
    EndpointHandler h = {.endpoint = "ListSpaceMembers",
                         .cb = OnListSpaceMembersEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}