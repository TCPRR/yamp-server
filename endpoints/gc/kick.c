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

int OnGCKickMemberEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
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
    if (!IsGCOwner(usr->id, gcid) || !IsInGC(userid, gcid)) {
        return YAMP_FORBIDDEN;
    }

    RemoveMemberFromGC(userid, gcid);
    YampUser** members;
    int n = ListGCMembersObjectsFromID(gcid, &members);
    for (int i = 0; i < n; i++) {
        PushMemberLeft(members[i]->id, userid, gcid);
    }
    FreeUserArray(members, n);
    PushChannelDeleted(userid, gcid);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterGCKickMemberEndpoint(void) {
    EndpointHandler h = {.endpoint = "GC_KickMember",
                         .cb = OnGCKickMemberEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}