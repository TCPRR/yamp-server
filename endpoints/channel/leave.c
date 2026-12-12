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

int OnLeaveChannelEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
                           cJSON* responsebuild, Connection* con) {
    UserSession* usrses = FindSessionByConnection(con);
    YampUser* usr = usrses->user;

    char* channel =
        cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "channel"));
    if (!channel) {
        return YAMP_MALFORMED_REQUEST;
    }
    int chtype = GetChannelTypeFromID(channel);
    if (chtype == -1 || !IsInChannelID(usr, channel)) {
        return YAMP_FORBIDDEN;
    }

    int n = 0;
    char** ids = CollectChannelMemberIDs(channel, chtype, &n);
    for (int i = 0; i < n; i++)
        PushLeftChannel(ids[i], usr->id, channel);
    FreeIDList(ids, n);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterLeaveChannelEndpoint(void) {
    EndpointHandler h = {.endpoint = "LeaveChannel",
                         .cb = OnLeaveChannelEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}