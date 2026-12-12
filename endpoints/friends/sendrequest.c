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

int OnSendFriendReqEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
                            cJSON* responsebuild, Connection* con) {
    UserSession* usrses = FindSessionByConnection(con);
    YampUser* usr = usrses->user;

    char* target =
        cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "to"));
    if (!target) {
        return YAMP_MALFORMED_REQUEST;
    }

    char* targetid = (char*)GetUserIDFromName(target);
    if (!targetid) {
        return YAMP_NO_SUCH_OBJECT;
    }

    int ret = YAMP_OK;
    if (strcmp(usr->id, targetid) == 0) {
        ret = YAMP_CANNOT_FRIEND_SELF;
    } else if (AreFriends(usr->id, targetid)) {
        ret = YAMP_ALREADY_FRIENDS;
    } else {
        CreateFriendReq(usr->id, targetid);
        PushFQ(targetid, usr->id);
    }
    free(targetid);
    return ret;
}
__attribute__((constructor)) static void RegisterSendFriendReqEndpoint(void) {
    EndpointHandler h = {.endpoint = "SendFriendReq",
                         .cb = OnSendFriendReqEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}