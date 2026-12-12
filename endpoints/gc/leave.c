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

int OnLeaveGCEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
                      cJSON* responsebuild, Connection* con) {
    UserSession* usrses = FindSessionByConnection(con);
    YampUser* usr = usrses->user;

    char* gcid =
        cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "gc"));
    if (!gcid) {
        return YAMP_MALFORMED_REQUEST;
    }
    if (!IsInGC(usr->id, gcid)) {
        return YAMP_MALFORMED_REQUEST;
    }
    if (IsGCOwner(usr->id, gcid)) {
        return YAMP_OWNER_CANNOT_LEAVE;
    }

    RemoveMemberFromGC(usr->id, gcid);
    YampUser** members;
    int n = ListGCMembersObjectsFromID(gcid, &members);
    for (int i = 0; i < n; i++) {
        PushMemberLeft(members[i]->id, usr->id, gcid);
    }
    FreeUserArray(members, n);
    PushChannelDeleted(usr->id, gcid);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterLeaveGCEndpoint(void) {
    EndpointHandler h = {.endpoint = "LeaveGC",
                         .cb = OnLeaveGCEndpoint,
                         .RequiresAuth = 1};
    RegisterEndpoint(&h);
}