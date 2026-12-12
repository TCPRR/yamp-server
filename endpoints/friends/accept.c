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

int OnAcceptFriendReqEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
                              cJSON* responsebuild, Connection* con) {
    UserSession* usrses = FindSessionByConnection(con);
    YampUser* usr = usrses->user;

    char* sender =
        cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "user"));
    if (!sender) {
        return YAMP_MALFORMED_REQUEST;
    }

    if (!DestroyFriendReq(sender, usr->id)) {
        return YAMP_NO_SUCH_OBJECT; // no such request
    }
    if (AreFriends(sender, usr->id)) {
        return YAMP_ALREADY_FRIENDS;
    }

    CreateFriendship(sender, usr->id);
    PushNewFriend(sender, usr->id);
    PushNewFriend(usr->id, sender);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterAcceptFriendReqEndpoint(void) {
    EndpointHandler h = {.endpoint = "AcceptFriendReq",
                         .cb = OnAcceptFriendReqEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}