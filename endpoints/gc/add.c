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
#include <config.h>

int OnGCAddMemberEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
                          cJSON* responsebuild, Connection* con) {
    UserSession* usrses = FindSessionByConnection(con);
    YampUser* usr = usrses->user;

    char* userid =
        cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "user"));
    char* gcid =
        cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "gc"));
    if (!userid || !gcid) {
        return YAMP_MALFORMED_REQUEST;
    }

    if (GetChannelTypeFromID(gcid) != YAMP_GC) {
        return YAMP_FORBIDDEN;
    }
    if (GetGCMemberCount(gcid) >= config.gc_member_limit) {
        return YAMP_GROUP_FULL;
    }
    if (!IsInGC(usr->id, gcid) || IsInGC(userid, gcid)) {
        return YAMP_FORBIDDEN;
    }

    AddMemberToGC(userid, gcid);
    YampChannel* ch = CreateChannelObjectFromID(gcid);
    YampUser** members;
    int n = ListGCMembersObjectsFromID(gcid, &members);
    PushNewChannel(userid, ch);
    for (int i = 0; i < n; i++) {
        PushMemberJoined(members[i]->id, userid, gcid);
    }
    FreeUserArray(members, n);
    FreeChannelObject(ch);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterGCAddMemberEndpoint(void) {
    EndpointHandler h = {.endpoint = "GC_AddMember",
                         .cb = OnGCAddMemberEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}