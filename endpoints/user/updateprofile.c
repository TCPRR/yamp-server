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

int OnUpdateUserProfile(cJSON* PayloadParsed, cJSON* responsepayload,
						cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;

	cJSON* profile = cJSON_GetObjectItem(PayloadParsed, "profile");
	if (!profile) {
		return YAMP_MALFORMED_REQUEST;
	}

	const char *v_display, *v_pfp, *v_banner, *v_desc;
	FieldState s_display =
		ReadNullableString(profile, "display_name", &v_display);
	FieldState s_pfp = ReadNullableString(profile, "avatar", &v_pfp);
	FieldState s_banner = ReadNullableString(profile, "banner", &v_banner);
	FieldState s_desc = ReadNullableString(profile, "description", &v_desc);

	if (s_display == F_BAD || s_pfp == F_BAD || s_banner == F_BAD ||
		s_desc == F_BAD) {
		return YAMP_MALFORMED_REQUEST;
	}

	char* new_display = (s_display == F_SET) ? strdup(v_display) : NULL;
	char* new_pfp = (s_pfp == F_SET) ? strdup(v_pfp) : NULL;
	char* new_banner = (s_banner == F_SET) ? strdup(v_banner) : NULL;
	char* new_desc = (s_desc == F_SET) ? strdup(v_desc) : NULL;

	if ((s_display == F_SET && !new_display) || (s_pfp == F_SET && !new_pfp) ||
		(s_banner == F_SET && !new_banner) || (s_desc == F_SET && !new_desc)) {
		free(new_display);
		free(new_pfp);
		free(new_banner);
		free(new_desc);
		return YAMP_INTERNAL_ERROR;
	}

	YampUser tmp = *usr;
	if (s_display != F_ABSENT)
		tmp.displayname = new_display;
	if (s_pfp != F_ABSENT)
		tmp.pfp = new_pfp;
	if (s_banner != F_ABSENT)
		tmp.banner = new_banner;
	if (s_desc != F_ABSENT)
		tmp.description = new_desc;

	if (!UpdateUserProfile(usr->id, tmp)) {
		free(new_display);
		free(new_pfp);
		free(new_banner);
		free(new_desc);
		return YAMP_INTERNAL_ERROR;
	}

	if (s_display != F_ABSENT) {
		free(usr->displayname);
		usr->displayname = new_display;
	}
	if (s_pfp != F_ABSENT) {
		free(usr->pfp);
		usr->pfp = new_pfp;
	}
	if (s_banner != F_ABSENT) {
		free(usr->banner);
		usr->banner = new_banner;
	}
	if (s_desc != F_ABSENT) {
		free(usr->description);
		usr->description = new_desc;
	}

	int nids = 0;
	char** ids = CollectRelatedUserIDs(usr->id, 1, &nids);
	for (int i = 0; i < nids; i++)
		PushProfileUpdate(ids[i], usr->id);
	FreeIDList(ids, nids);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterUpdateProfile(void) {
	EndpointHandler h = {.endpoint = "UpdateUserProfile",
						 .cb = OnUpdateUserProfile,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}