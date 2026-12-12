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
#include <http.h>

int OnUpdateSpace(cJSON* PayloadParsed, cJSON* responsepayload,
				  cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	cJSON* new_space = cJSON_GetObjectItem(PayloadParsed, "space");
	if (!new_space) {
        return YAMP_MALFORMED_REQUEST;
	}
	char* space_id = cJSON_GetStringValue(cJSON_GetObjectItem(new_space, "id"));
	if (!space_id) {
        return YAMP_MALFORMED_REQUEST;
	}
	YampSpace* space = CreateSpaceObjectFromID(space_id);
	if (!space) {
        return YAMP_NO_SUCH_OBJECT;
	}
	if (strcmp(space->owner, usrses->user->id) != 0) {
		// TODO update this logic when we add the roles
        return YAMP_FORBIDDEN;
	}


	const char *v_display, *v_icon, *v_banner, *v_desc;
	int v_type;
	FieldState s_display =
		ReadNullableString(new_space, "display_name", &v_display);
	FieldState s_icon = ReadNullableString(new_space, "icon", &v_icon);
	FieldState s_banner = ReadNullableString(new_space, "banner", &v_banner);
	FieldState s_desc = ReadNullableString(new_space, "description", &v_desc);
	FieldState s_type = ReadNullableInt(new_space, "type", &v_type);

	if (s_display == F_BAD || s_icon == F_BAD || s_banner == F_BAD ||
		s_desc == F_BAD) {
		return YAMP_MALFORMED_REQUEST;
	}

	char* new_display = (s_display == F_SET) ? dup0(v_display) : NULL;
	char* new_icon = (s_icon == F_SET) ? dup0(v_icon) : NULL;
	char* new_banner = (s_banner == F_SET) ? dup0(v_banner) : NULL;
	char* new_desc = (s_desc == F_SET) ? dup0(v_desc) : NULL;
	int new_type = (s_type == F_SET) ? v_type : 0;

	if ((s_display == F_SET && !new_display) ||
		(s_icon == F_SET && !new_icon) || (s_banner == F_SET && !new_banner) ||
		(s_desc == F_SET && !new_desc)) {
		free(new_display);
		free(new_icon);
		free(new_banner);
		free(new_desc);
        return YAMP_INTERNAL_ERROR;
	}

	YampSpace tmp = *space;
	if (s_display != F_ABSENT)
		tmp.displayname = new_display;
	if (s_icon != F_ABSENT)
		tmp.icon = new_icon;
	if (s_banner != F_ABSENT)
		tmp.banner = new_banner;
	if (s_desc != F_ABSENT)
		tmp.description = new_desc;

	if (!UpdateSpace(space_id, &tmp)) {
		free(new_display);
		free(new_icon);
		free(new_banner);
		free(new_desc);
        return YAMP_INTERNAL_ERROR;
	}

	YampUser** members = NULL;
	int n_members = ListSpaceMembersObjectsFromID(space_id, &members);
	for (int i = 0; i < n_members; i++)
		PushSpaceUpdate(members[i]->id, space_id);
	FreeUserArray(members, n_members);
	FreeSpaceObject(space);
    return 0;
}
__attribute__((constructor)) static void RegisterUpdateSpaceEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "UpdateSpace", .cb = OnUpdateSpace, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}