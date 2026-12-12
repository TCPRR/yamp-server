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

int OnListConversationsEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
                                cJSON* responsebuild, Connection* con) {
    UserSession* usrses = FindSessionByConnection(con);
    YampUser* usr = usrses->user;

    cJSON* tmp;
    if (usr->username) {
        if (CreateConvListFromUserID(usr->id, &tmp)) {
            cJSON_AddItemToObject(responsepayload, "conversations", tmp);
        }
    }
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterListConversationsEndpoint(void) {
    EndpointHandler h = {.endpoint = "ListConversations",
                         .cb = OnListConversationsEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}