#include <cjson/cJSON.h>
#include "types.h"
#include "globals.h"
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include "network.h"
#include <stdlib.h>
#include <time.h>
#include "helpers.h"
#include <openssl/sha.h>
#include <openssl/rand.h>
#include "handlers.h"
#include "roles.h"

static void CopyID(char* dst, size_t cap, const char* src) {
	strncpy(dst, src ? src : "", cap - 1);
	dst[cap - 1] = '\0';
}
int64_t NowMs(void) {
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
int GenerateID_Inline(char* id) {
	static const char alphabet[] = "0123456789abcdefghijklmnopqrstuv";
	uint64_t t = (uint64_t)NowMs();

	for (int i = 8; i >= 0; i--) {
		id[i] = alphabet[t & 31];
		t >>= 5;
	}
	for (int pos = 9; pos < 12;) {
		unsigned char byte;
		if (RAND_bytes(&byte, 1) != 1)
			return 0;
		if (byte >= 224)
			continue;
		id[pos++] = alphabet[byte % 32];
	}
	id[12] = '\0';
	return 1;
}
int GenerateID(char** id) {
	if (!id)
		return 0;
	*id = malloc(13);
	int ok = GenerateID_Inline(*id);
	if (!ok) {
		free(*id);
	}
	return ok;
}

int GenerateToken_Inline(char* id) {
	static const char alphabet[] = "0123456789abcdefghijklmnopqrstuvwxyz";

	int pos = 0;

	while (pos < 256) {
		unsigned char byte;

		if (RAND_bytes(&byte, 1) != 1) {
			return 0;
		}

		if (byte >= 252)
			continue;

		(id)[pos++] = alphabet[byte % 36];
	}

	(id)[256] = '\0';

	return 1;
}

int GenerateUploadToken_Inline(char* id) {
	static const char alphabet[] = "0123456789abcdefghijklmnopqrstuvwxyz";

	int pos = 0;

	while (pos < 256) {
		unsigned char byte;

		if (RAND_bytes(&byte, 1) != 1) {
			return 0;
		}

		if (byte >= 252)
			continue;

		(id)[pos++] = alphabet[byte % 36];
	}

	(id)[256] = '\0';

	return 1;
}
cJSON* CreateStatusJSON(YampStatus* status) {
	cJSON* stat = cJSON_CreateObject();
	cJSON_AddStringToObject(stat, "status", status->status);
	cJSON_AddStringToObject(stat, "rpc_desc", status->RPCDesc);
	cJSON_AddStringToObject(stat, "rpc_icon", status->RPCIcon);
	cJSON_AddStringToObject(stat, "rpc_name", status->RPCName);
	return stat;
}
YampStatus* ParseStatusJSON(cJSON* status) {
	YampStatus* stat = malloc(sizeof(*stat));
	stat->status =
		dup0(cJSON_GetStringValue(cJSON_GetObjectItem(status, "status")));
	stat->RPCDesc =
		dup0(cJSON_GetStringValue(cJSON_GetObjectItem(status, "rpc_desc")));
	stat->RPCIcon =
		dup0(cJSON_GetStringValue(cJSON_GetObjectItem(status, "rpc_icon")));
	stat->RPCName =
		dup0(cJSON_GetStringValue(cJSON_GetObjectItem(status, "rpc_name")));
	return stat;
}

void FreeStatusFields(YampStatus* stat) {
	if (!stat) {
		return;
	}
	free(stat->status);
	free(stat->RPCDesc);
	free(stat->RPCIcon);
	free(stat->RPCName);
}
void FreeStatusObject(YampStatus* stat) {
	if (!stat) {
		return;
	}
	FreeStatusFields(stat);
	free(stat);
}
YampStatus* DupStatusObject(YampStatus* stat) {
	YampStatus* heapstat = malloc(sizeof(*heapstat));
	heapstat->status = dup0(stat->status);
	heapstat->RPCDesc = dup0(stat->RPCDesc);
	heapstat->RPCIcon = dup0(stat->RPCIcon);
	heapstat->RPCName = dup0(stat->RPCName);
	return heapstat;
}
// Handy filler if the users are not logged in
YampStatus* CreateOfflineStatus() {
	YampStatus* heapstat = malloc(sizeof(*heapstat));
	heapstat->status = strdup("offline");
	heapstat->RPCDesc = NULL;
	heapstat->RPCIcon = NULL;
	heapstat->RPCName = NULL;
	return heapstat;
}
// Handy filler when the user logs in now
YampStatus* CreateOnlineStatus() {
	YampStatus* heapstat = malloc(sizeof(*heapstat));
	heapstat->status = strdup("online");
	heapstat->RPCDesc = NULL;
	heapstat->RPCIcon = NULL;
	heapstat->RPCName = NULL;
	return heapstat;
}
cJSON* CreateUserJSON(YampUser* user) {
	cJSON* obj = cJSON_CreateObject();

	cJSON_AddNullableStringToObject(obj, "id", user->id);
	cJSON_AddNullableStringToObject(obj, "name", user->username);
	cJSON_AddNullableStringToObject(obj, "display_name", user->displayname);
	cJSON_AddNullableStringToObject(obj, "description", user->description);
	cJSON_AddNullableStringToObject(obj, "avatar", user->pfp);

	cJSON* status_obj = CreateStatusJSON(user->status);
	cJSON_AddItemToObject(obj, "status", status_obj);

	return obj;
}

void FreeUserFields(YampUser* u) {
	free(u->username);
	free(u->displayname);
	free(u->pfp);
	free(u->description);
	FreeStatusObject(u->status);
}
void FreeUserObject(YampUser* u) {
	if (!u)
		return;
	FreeUserFields(u);
	free(u);
}

YampUser* DupUserObject(YampUser* usr) {
	YampUser* heapusr = malloc(sizeof(*heapusr));
	*heapusr = *usr;
	heapusr->username = dup0(usr->username);
	heapusr->displayname = dup0(usr->displayname);
	heapusr->description = dup0(usr->description);
	heapusr->pfp = dup0(usr->pfp);

	heapusr->status = DupStatusObject(usr->status);
	return heapusr;
}
/*******************************************************************************
 * Note: Sessions are not filled in, as theres not really any lookup code here,
 * be aware for networking-side code
 * @param rawusr The raw cJSON YAMP user
 * @return the final user object
 *******************************************************************************/
YampUser* ParseUserJSON(cJSON* rawusr) {
	YampUser usr;
	strncpy(usr.id, cJSON_GetObjectItem(rawusr, "id")->valuestring, 17);
	usr.username = (cJSON_GetObjectItem(rawusr, "name")->valuestring);
	cJSON* rawdisp = cJSON_GetObjectItem(rawusr, "display_name");
	if (rawdisp) {
		usr.displayname = (rawdisp->valuestring);
	} else {
		usr.displayname = NULL;
	}
	cJSON* rawdesc = cJSON_GetObjectItem(rawusr, "description");
	if (rawdesc) {
		usr.description = (rawdesc->valuestring);
	} else {
		usr.description = NULL;
	}
	cJSON* rawpfp = cJSON_GetObjectItem(rawusr, "avatar");
	if (rawpfp) {
		usr.pfp = (rawpfp->valuestring);
	} else {
		usr.pfp = NULL;
	}
	cJSON* rawstatus = cJSON_GetObjectItem(rawusr, "status");
	usr.status = NULL;
	if (rawstatus) {
		usr.status = ParseStatusJSON(rawstatus);
	} else {
		// Populate if the user was found
		YampUser* usr_stat = hashmap_get(UsersByID, &usr);
		if (usr_stat) {
			usr.status = usr_stat->status;
		} else {
			usr.status = CreateOfflineStatus(); // filler
		}
	}

	return DupUserObject(&usr);
}

/*********************************************************
  * RegisterUserAccount
  * Registers an user account

  * @return the registered user ID (HEAP! FREE THIS AS THE CALLER)
*********************************************************/
char* RegisterUserAccount(char* email, char* name, char* passwd) {
	const char* sql = "INSERT INTO users (name, display_name, password, id, "
					  "email) VALUES (?,?,?,?,?)";

	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	char passwdh[65];
	char* id = NULL;

	sha256_hex(passwd, passwdh);

	if (!GenerateID(&id)) {
		sqlite3_finalize(stmt);
		return 0;
	}

	sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, name, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, passwdh, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 4, id, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(stmt, 5, email, -1, SQLITE_STATIC);

	int ok = sqlite3_step(stmt) == SQLITE_DONE;

	sqlite3_finalize(stmt);

	return ok ? id : 0;
}
int UpdateUserProfile(char* id, YampUser newprofile) {
	const char* sql =
		"UPDATE users SET display_name=?,pfp=?,description=? WHERE id=?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, newprofile.displayname, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, newprofile.pfp, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, newprofile.description, -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(stmt, 4, id, -1, SQLITE_TRANSIENT);
	int ok = sqlite3_step(stmt) == SQLITE_DONE;

	sqlite3_finalize(stmt);

	return ok;
}
char* GetSpaceIDFromName(char* name) {
	const char* sql = "SELECT id FROM spaces WHERE name = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		char* str = strdup(sqlite3_column_text(stmt, 0));
		sqlite3_finalize(stmt);
		return str;
	}
	sqlite3_finalize(stmt);
	return NULL;
}
char* GetUserIDFromName(char* name) {
	const char* sql = "SELECT id FROM users WHERE name = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		char* str = strdup(sqlite3_column_text(stmt, 0));
		sqlite3_finalize(stmt);
		return str;
	}
	sqlite3_finalize(stmt);
	return NULL;
}
YampSpace* DupSpaceObject(YampSpace* in) {
	YampSpace* heapspace = malloc(sizeof(*heapspace));
	strncpy((heapspace)->id, in->id, 17);
	heapspace->name = dup0(in->name);
	heapspace->displayname = dup0(in->displayname);
	heapspace->icon = dup0(in->icon);
	heapspace->banner = dup0(in->banner);
	heapspace->description = dup0(in->description);
	heapspace->owner = dup0(in->owner);
	heapspace->type = in->type;
	return heapspace;
}
void FreeSpaceObject(YampSpace* in) {
	FreeRoleArray(in->roles, in->nRoles);
	FreeRoleArray(in->ownRoles, in->nOwnRoles);
	for (int i = 0; i < in->nChannels; i++)
		FreeChannelObject(in->channels[i]);
	free(in->channels);
	free(in->name);
	free(in->displayname);
	free(in->icon);
	free(in->banner);
	free(in->description);
	free(in->owner);
	free(in);
}
YampSpace* CreateSpaceObjectFromID(char* id) {
	const char* sql =
		"SELECT name,display_name,icon,banner,description,type,owner FROM "
		"spaces WHERE id "
		"= ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);

	if (sqlite3_step(stmt) == SQLITE_ROW) {
		YampSpace* output = malloc(sizeof(YampSpace));
		*output = (YampSpace){0};
		strncpy((output)->id, id, 17);
		(output)->name = dup0(sqlite3_column_text(stmt, 0));
		(output)->displayname = dup0(sqlite3_column_text(stmt, 1));
		(output)->icon = dup0(sqlite3_column_text(stmt, 2));
		(output)->banner = dup0(sqlite3_column_text(stmt, 3));
		(output)->description = dup0(sqlite3_column_text(stmt, 4));
		(output)->type = sqlite3_column_int(stmt, 5);
		(output)->owner = dup0(sqlite3_column_text(stmt, 6));
		sqlite3_finalize(stmt);
		return output;
	} else {
		sqlite3_finalize(stmt);
		return NULL;
	}
	sqlite3_finalize(stmt);
}
// please use the Ex variant now
YampSpace* CreateSpaceObjectFromIDEx(const char* id, const char* viewer,
									 uint32_t with) {
	YampSpace* spc = CreateSpaceObjectFromID(id);
	if (!spc) {
		return NULL;
	}
	if (with & YAMP_SPACE_WITH_CHANNELS) {
		spc->nChannels = CreateChannelsListFromID(id, NULL, &spc->channels);
	}
	if (with & YAMP_SPACE_WITH_ROLES) {
		spc->nRoles = ListRoleObjectsFromSpaceID(id, &spc->roles);
	}
	if (with & YAMP_SPACE_WITH_PERMS) {
		spc->nOwnRoles =
			ListUserRoleObjectsInSpace(viewer, id, 1, &spc->ownRoles);
	}
	return spc;
}
int IsSpaceOwner(char* space_id, char* id) {
	const char* sql = "SELECT 1 FROM "
					  "spaces WHERE owner = ? AND id "
					  "= ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, space_id, -1, SQLITE_STATIC);

	if (sqlite3_step(stmt) == SQLITE_ROW) {
		sqlite3_finalize(stmt);
		return 1;
	} else {
		sqlite3_finalize(stmt);
		return 0;
	}
	sqlite3_finalize(stmt);
}
cJSON* CreateSpaceJSON(YampSpace* in) {
	if (!in) {
		return NULL;
	}
	cJSON* out = cJSON_CreateObject();
	cJSON_AddNullableStringToObject(out, "id", in->id);
	cJSON_AddNullableStringToObject(out, "name", in->name);
	cJSON_AddNullableStringToObject(out, "display_name", in->displayname);
	cJSON_AddNullableStringToObject(out, "icon", in->icon);
	cJSON_AddNullableStringToObject(out, "banner", in->banner);
	cJSON_AddNullableStringToObject(out, "description", in->description);
	cJSON_AddNullableStringToObject(out, "owner", in->owner);
	cJSON_AddNumberToObject(out, "type", in->type);
	if (in->roles && in->nRoles > 0) {
		cJSON* r = CreateRolesArrayJSON(in->roles, in->nRoles);
		if (r)
			cJSON_AddItemToObject(out, "roles", r);
	}
	if (in->ownRoles && in->nOwnRoles > 0) {
		cJSON* r = CreateRolesArrayJSON(in->ownRoles, in->nOwnRoles);
		if (r)
			cJSON_AddItemToObject(out, "own_roles", r);
	}
	if (in->channels && in->nChannels > 0) {
		cJSON* arr = cJSON_AddArrayToObject(out, "channels");
		for (int i = 0; i < in->nChannels; i++)
			cJSON_AddItemToArray(arr, CreateChannelJSON(in->channels[i]));
	}
	return out;
}
cJSON* CreateSpaceJSONFromID(char* id) {
	YampSpace* space = CreateSpaceObjectFromID(id);
	if (!space) {
		return NULL;
	}
	cJSON* out = CreateSpaceJSON(space);
	FreeSpaceObject(space);
	return out;
}
cJSON* CreateSpaceJSONFromIDEx(const char* id, const char* viewer,
							   uint32_t with) {
	YampSpace* space = CreateSpaceObjectFromIDEx(id, viewer, with);
	if (!space) {
		return NULL;
	}
	cJSON* out = CreateSpaceJSON(space);
	FreeSpaceObject(space);
	return out;
}
int UpdateSpace(char* id, YampSpace* newspace) {
	// dont include name and owner here for safety
	// those will get their own handling, like users
	const char* sql =
		"UPDATE spaces SET display_name=?,icon=?,banner=?,description=?,type=? "
		"WHERE id=?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, newspace->displayname, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, newspace->icon, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, newspace->banner, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 4, newspace->description, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 5, newspace->type);
	sqlite3_bind_text(stmt, 6, id, -1, SQLITE_STATIC);
	int ok = sqlite3_step(stmt) == SQLITE_DONE;

	sqlite3_finalize(stmt);

	return ok;
}
int CreateUserObjectFromID(const char* id, YampUser** output) {
	const char* sql = "SELECT name, display_name, pfp, description "
					  "FROM users WHERE id = ?";

	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);

	if (sqlite3_step(stmt) != SQLITE_ROW) {
		sqlite3_finalize(stmt);
		return 0;
	}

	*output = malloc(sizeof(YampUser));
	**output = (YampUser){0};

	strncpy((*output)->id, id, sizeof((*output)->id) - 1);

	(*output)->username = dup0(sqlite3_column_text(stmt, 0));
	(*output)->displayname = dup0(sqlite3_column_text(stmt, 1));
	(*output)->pfp = dup0(sqlite3_column_text(stmt, 2));
	(*output)->description = dup0(sqlite3_column_text(stmt, 3));

	sqlite3_finalize(stmt);

	const YampUser* usr = FindUserByID(id);

	if (usr && usr->status && strcmp(usr->status->status, "offline") != 0) {
		(*output)->status = DupStatusObject(usr->status);
	} else {
		(*output)->status = CreateOfflineStatus();
	}

	return 1;
}

int CreateUserJSONFromID(const char* id, cJSON** output) {
	YampUser* u;
	if (!CreateUserObjectFromID(id, &u))
		return 0;
	*output = CreateUserJSON(u);
	FreeUserObject(u);
	return 1;
}

int CreateUserJSONFromUsername(const char* name, cJSON** output) {
	char* id = GetUserIDFromName(name);
	if (!id)
		return 0;
	int ok = CreateUserJSONFromID(id, output);
	free(id);
	return ok;
}
char* CreateSpaceInvite(const char* space_id, int uses) {
	static const char A[] = "0123456789abcdefghijklmnopqrstuvwxyz";
	uint64_t v;
	if (RAND_bytes((unsigned char*)&v, sizeof v) != 1)
		return NULL;
	v %= 2821109907456ULL; // ultra massive fucking number to make it even more
						   // random
	char code[9];
	for (int i = 7; i >= 0; i--) {
		code[i] = A[v % 36];
		v /= 36;
	}
	code[8] = '\0';

	const char* sql =
		"INSERT INTO \"space-invites\" (space, uses, code) VALUES (?,?,?)";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return NULL;
	sqlite3_bind_text(stmt, 1, space_id, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 2, uses);
	sqlite3_bind_text(stmt, 3, code, -1, SQLITE_STATIC);
	int ok = sqlite3_step(stmt) == SQLITE_DONE;
	sqlite3_finalize(stmt);
	return ok ? strdup(code) : NULL;
}
cJSON* GetSpaceDetailsFromInvite(const char* invite) {
	const char* sql = "SELECT space FROM \"space-invites\" WHERE code = ?";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return NULL;
	sqlite3_bind_text(stmt, 1, invite, -1, SQLITE_STATIC);

	cJSON* space = NULL;
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		space = CreateSpaceJSONFromID(sqlite3_column_text(stmt, 0));
	}
	sqlite3_finalize(stmt);
	return space;
}
cJSON* CreateRoleJSON(const YampRole* r) {
	cJSON* obj = cJSON_CreateObject();
	if (!obj)
		return NULL;
	char perms[24];
	snprintf(perms, sizeof perms, "%llu", (unsigned long long)r->perms);
	cJSON_AddNullableStringToObject(obj, "id", r->id);
	cJSON_AddNullableStringToObject(obj, "name", r->name);
	cJSON_AddNumberToObject(obj, "index", r->idx);
	cJSON_AddStringToObject(obj, "perms", perms);
	return obj;
}

cJSON* CreateRolesArrayJSON(YampRole* const* roles, int n) {
	cJSON* arr = cJSON_CreateArray();
	if (!arr)
		return NULL;
	for (int i = 0; i < n; i++) {
		cJSON* o = CreateRoleJSON(roles[i]);
		if (!o || !cJSON_AddItemToArray(arr, o)) {
			cJSON_Delete(o);
			cJSON_Delete(arr);
			return NULL;
		}
	}
	return arr;
}
static YampRole* RoleFromRow(sqlite3_stmt* stmt) {
	YampRole* r = calloc(1, sizeof *r);
	if (!r)
		return NULL;
	const char* id = (const char*)sqlite3_column_text(stmt, 0);
	snprintf(r->id, sizeof r->id, "%s", id ? id : "");
	r->name = dup0((const char*)sqlite3_column_text(stmt, 1));
	r->idx = sqlite3_column_int(stmt, 2);
	r->perms = (YampPerms)sqlite3_column_int64(stmt, 3);
	return r;
}

void FreeRoleObject(YampRole* r) {
	if (!r)
		return;
	free(r->name);
	free(r);
}

void FreeRoleArray(YampRole** arr, int n) {
	for (int i = 0; i < n; i++)
		FreeRoleObject(arr[i]);
	free(arr);
}

YampRole* DupRoleObject(const YampRole* in) {
	YampRole* r = malloc(sizeof *r);
	if (!r)
		return NULL;
	*r = *in;
	r->name = dup0(in->name);
	return r;
}

YampRole* CreateRoleObjectFromID(const char* sid, const char* rid) {
	const char* sql = "SELECT id,name,idx,perm FROM roles "
					  "WHERE \"space-id\"=? AND id=?";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return NULL;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, rid, -1, SQLITE_STATIC);

	YampRole* r = NULL;
	if (sqlite3_step(stmt) == SQLITE_ROW)
		r = RoleFromRow(stmt);
	sqlite3_finalize(stmt);
	return r;
}

int ListRoleObjectsFromSpaceID(const char* sid, YampRole*** out) {
	const char* sql = "SELECT id,name,idx,perm FROM roles "
					  "WHERE \"space-id\"=? ORDER BY idx";
	sqlite3_stmt* stmt;
	*out = NULL;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);

	YampRole** arr = NULL;
	int n = 0, cap = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			YampRole** g = realloc(arr, cap * sizeof *arr);
			if (!g)
				goto fail;
			arr = g;
		}
		YampRole* r = RoleFromRow(stmt);
		if (!r)
			goto fail;
		arr[n++] = r;
	}
	sqlite3_finalize(stmt);
	*out = arr;
	return n;

fail:
	FreeRoleArray(arr, n);
	sqlite3_finalize(stmt);
	return -1;
}
cJSON* ListRolesJSONFromSpaceID(const char* sid) {
	YampRole** roles;
	int n = ListRoleObjectsFromSpaceID(sid, &roles);
	if (n < 0)
		return NULL;
	cJSON* arr = CreateRolesArrayJSON(roles, n);
	FreeRoleArray(roles, n);
	return arr;
}
/*****************************************************************
	int CreateRole
	@param char* space_id	Space ID
	@param char* idx	Index to insert at, can be set to -1 for top-most
	@param char* name	Initial name
	@param char* init_id	(Nullable for an automatically generated one)
*****************************************************************/
int CreateRole(char* space_id, int idx, char* name, char* init_id,
			   YampPerms init_perms) {
	if(idx == 0){
		// do not shift the base role
		return 0;
	}
	if (idx != -1) {
		// reposition the roles
		const char* psql = "UPDATE \"roles\" SET \"idx\" = \"idx\"+1 WHERE "
						   "\"idx\" >= ? AND \"space-id\" = ?";
		sqlite3_stmt* pstmt;

		if (sqlite3_prepare_v2(DB, psql, -1, &pstmt, NULL) != SQLITE_OK)
			return 0;
		sqlite3_bind_int(pstmt, 1, idx);
		sqlite3_bind_text(pstmt, 2, space_id, -1, SQLITE_STATIC);
		if (sqlite3_step(pstmt) != SQLITE_DONE) {
			sqlite3_finalize(pstmt);
			return 0;
		}
		sqlite3_finalize(pstmt);
	}
	int processed_idx = 0;
	if (idx == -1) {
		const char* sql =
			"SELECT COALESCE(MAX(\"idx\"), -1) + 1 FROM \"roles\" "
			"WHERE \"space-id\" = ?";
		sqlite3_stmt* stmt;
		if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
			return 0;
		sqlite3_bind_text(stmt, 1, space_id, -1, SQLITE_STATIC);
		if (sqlite3_step(stmt) == SQLITE_ROW)
			processed_idx = sqlite3_column_int(stmt, 0);
		sqlite3_finalize(stmt);
	} else {
		processed_idx = idx;
	}
	const char* sql = "INSERT INTO \"roles\" "
					  "(\"space-id\",\"id\",\"name\",\"idx\",\"perm\") "
					  "VALUES (?,?,?,?,?)";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_text(stmt, 1, space_id, -1, SQLITE_STATIC);
	char id[17]; // if i put it inside that if, it'll get popped out the stack
				 // and dangle, C has block-level freeing of stack
	// SQLITE_STATIC expects consts
	if (!init_id) {
		GenerateID_Inline(id);
		sqlite3_bind_text(stmt, 2, id, -1, SQLITE_STATIC);
	} else {
		sqlite3_bind_text(stmt, 2, init_id, -1, SQLITE_STATIC);
	}
	if (name) {
		sqlite3_bind_text(stmt, 3, name, -1, SQLITE_STATIC);
	} else {
		sqlite3_bind_text(stmt, 3, "New Role", -1, SQLITE_STATIC);
	}
	sqlite3_bind_int(stmt, 4, processed_idx);
	sqlite3_bind_int64(stmt, 5, init_perms);
	if (sqlite3_step(stmt) != SQLITE_DONE) {
		sqlite3_finalize(stmt);
		return 0;
	}
	sqlite3_finalize(stmt);
	return 1;
}
int GrantRole(char* role_id, char* space_id, char* user_id) {
	if (!IsInSpaceViaUserID(user_id, space_id)) {
		return 0;
	}
	const char* sql = "INSERT INTO \"user-role\" (\"space-id\", \"user-id\", "
					  "\"role-id\") VALUES (?,?,?)";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_text(stmt, 1, space_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, user_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, role_id, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return rc == SQLITE_DONE;
}

int GetRoleIdx(const char* sid, const char* rid, int* idx) {
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(
			DB, "SELECT idx FROM roles WHERE \"space-id\"=? AND id=?", -1,
			&stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, rid, -1, SQLITE_STATIC);
	int ok = sqlite3_step(stmt) == SQLITE_ROW;
	if (ok)
		*idx = sqlite3_column_int(stmt, 0);
	sqlite3_finalize(stmt);
	return ok;
}

int GetMaxRoleIdx(const char* sid) {
	sqlite3_stmt* stmt;
	int m = 0;
	if (sqlite3_prepare_v2(DB,
						   "SELECT COALESCE(MAX(idx),0) FROM roles WHERE "
						   "\"space-id\"=?",
						   -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW)
		m = sqlite3_column_int(stmt, 0);
	sqlite3_finalize(stmt);
	return m;
}

// returns the highest idx'd role they can manage
int GetRoleManageContext(char* uid, char* sid, int* top) {
	if (IsSpaceOwner(sid, uid)) {
		*top = INT_MAX;
		return 1;
	}
	YampPerms p;
	if (!GetUserPermsInSpace(uid, sid, &p))
		return 0;
	if (!(p & (YAMP_PERM_ADMINISTRATOR | YAMP_PERM_MANAGE_ROLES)))
		return 0;

	const char* sql =
		"SELECT COALESCE(MAX(r.idx),0) FROM roles r WHERE r.\"space-id\"=?2 "
		"AND (r.idx=0 OR r.id IN (SELECT \"role-id\" FROM \"user-role\" "
		"WHERE \"user-id\"=?1 AND \"space-id\"=?2))";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, sid, -1, SQLITE_STATIC);
	*top = 0;
	if (sqlite3_step(stmt) == SQLITE_ROW)
		*top = sqlite3_column_int(stmt, 0)-1;
	sqlite3_finalize(stmt);
	return 1;
}
/*****************************************************************
	int ListUserRoleObjectsInSpace
	@param uid			User ID
	@param sid			Space ID
	@param include_base	Also include the base role (idx 0), like
						GetUserPermsInSpace does
	@param out			Heap array of YampRole*, ordered by idx ASC
						(FreeRoleArray as the caller)
	@return count, or -1 on error
*****************************************************************/
int ListUserRoleObjectsInSpace(const char* uid, const char* sid,
							   int include_base, YampRole*** out) {
	const char* sql =
		"SELECT r.id,r.name,r.idx,r.perm FROM roles r "
		"WHERE r.\"space-id\"=?2 AND ((?3 AND r.idx=0) OR r.id IN "
		"  (SELECT \"role-id\" FROM \"user-role\" "
		"   WHERE \"user-id\"=?1 AND \"space-id\"=?2)) "
		"ORDER BY r.idx ASC";
	sqlite3_stmt* stmt;
	*out = NULL;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, sid, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 3, include_base ? 1 : 0);

	YampRole** arr = NULL;
	int n = 0, cap = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			YampRole** g = realloc(arr, cap * sizeof *arr);
			if (!g)
				goto fail;
			arr = g;
		}
		YampRole* r = RoleFromRow(stmt);
		if (!r)
			goto fail;
		arr[n++] = r;
	}
	sqlite3_finalize(stmt);
	*out = arr;
	return n;

fail:
	FreeRoleArray(arr, n);
	sqlite3_finalize(stmt);
	return -1;
}

/*****************************************************************
	YampRole* GetUserTopRoleObject
	Highest idx role the user has been granted in the space.
	Does not return the base role; NULL if they have no granted role.
	(HEAP! FreeRoleObject as the caller)
*****************************************************************/
YampRole* GetUserTopRoleObject(const char* uid, const char* sid) {
	const char* sql = "SELECT r.id,r.name,r.idx,r.perm FROM roles r "
					  "WHERE r.\"space-id\"=?2 AND r.id IN "
					  "  (SELECT \"role-id\" FROM \"user-role\" "
					  "   WHERE \"user-id\"=?1 AND \"space-id\"=?2) "
					  "ORDER BY r.idx DESC LIMIT 1";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return NULL;
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, sid, -1, SQLITE_STATIC);

	YampRole* r = NULL;
	if (sqlite3_step(stmt) == SQLITE_ROW)
		r = RoleFromRow(stmt);
	sqlite3_finalize(stmt);
	return r;
}
// A full uint64_t bitmask leaves no space for the function success, so we use
// an out parameter for the value instead
int GetUserPermsInSpace(char* uid, char* sid, YampPerms* out) {
	if (IsSpaceOwner(sid, uid)) {
		*out = YAMP_PERM_ADMINISTRATOR;
		return 1;
	}

	// Membership check (otherwise non-members would get base perms)
	const char* msql = "SELECT 1 FROM \"user-space\" "
					   "WHERE \"user-id\" = ? AND \"space-id\" = ?";

	// Base role (idx 0) + every role the user has, lowest idx first
	const char* sql =
		"SELECT r.\"perm\" FROM \"roles\" r "
		"WHERE r.\"space-id\" = ?2 AND (r.\"idx\" = 0 OR r.\"id\" IN "
		"  (SELECT \"role-id\" FROM \"user-role\" "
		"   WHERE \"user-id\" = ?1 AND \"space-id\" = ?2)) "
		"ORDER BY r.\"idx\" ASC";

	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, msql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, sid, -1, SQLITE_STATIC);
	int member = sqlite3_step(stmt) == SQLITE_ROW;
	sqlite3_finalize(stmt);
	if (!member)
		return 0;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, sid, -1, SQLITE_STATIC);

	uint64_t acc = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		acc |= (uint64_t)sqlite3_column_int64(stmt, 0);
	}
	sqlite3_finalize(stmt);

	*out = (YampPerms)acc;
	return 1;
}

int RevokeRole(const char* rid, const char* sid, const char* uid) {
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB,
						   "DELETE FROM \"user-role\" WHERE \"space-id\"=? "
						   "AND \"user-id\"=? AND \"role-id\"=?",
						   -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, rid, -1, SQLITE_STATIC);
	int ok = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(DB) > 0;
	sqlite3_finalize(stmt);
	return ok;
}
int UpdateRole(const char* sid, const char* rid, const char* name, int set_perm,
			   YampPerms perm) {
	const char* sql = "UPDATE roles SET name=COALESCE(?3,name), "
					  "perm=CASE WHEN ?4 THEN ?5 ELSE perm END "
					  "WHERE \"space-id\"=?1 AND id=?2";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, rid, -1, SQLITE_STATIC);
	if (name)
		sqlite3_bind_text(stmt, 3, name, -1, SQLITE_STATIC);
	else
		sqlite3_bind_null(stmt, 3);
	sqlite3_bind_int(stmt, 4, set_perm);
	sqlite3_bind_int64(stmt, 5, (sqlite3_int64)perm);
	int ok = sqlite3_step(stmt) == SQLITE_DONE &&
			 sqlite3_changes(DB) > 0; // if anything even happened lmao
	sqlite3_finalize(stmt);
	return ok;
}
int DeleteRole(const char* sid, const char* rid) {
	int idx;
	if (!GetRoleIdx(sid, rid, &idx) ||
		idx == 0) // base role is perm, do NOT EVER allow deleting it otherwise
				  // state fucks up
		return 0;

	sqlite3_stmt* stmt = NULL;
	int rc;

	if (sqlite3_exec(DB, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
		return 0;

	// drop every grant of this role
	if (sqlite3_prepare_v2(DB,
						   "DELETE FROM \"user-role\" "
						   "WHERE \"space-id\" = ? AND \"role-id\" = ?",
						   -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, rid, -1, SQLITE_STATIC);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	// the role itself
	if (sqlite3_prepare_v2(
			DB, "DELETE FROM roles WHERE \"space-id\" = ? AND id = ?", -1,
			&stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, rid, -1, SQLITE_STATIC);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE || sqlite3_changes(DB) != 1)
		goto fail;

	// close the gap above it
	if (sqlite3_prepare_v2(DB,
						   "UPDATE roles SET idx = idx - 1 "
						   "WHERE \"space-id\" = ? AND idx > ?",
						   -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 2, idx);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	if (sqlite3_exec(DB, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
		goto fail;
	return 1;

fail:
	sqlite3_finalize(stmt);
	sqlite3_exec(DB, "ROLLBACK", NULL, NULL, NULL);
	return 0;
}

int MoveRole(const char* sid, const char* rid, int new_idx, int* final_idx) {
	int old;
	if (!GetRoleIdx(sid, rid, &old) || old == 0)
		return 0;

	int max = GetMaxRoleIdx(sid);
	if (new_idx < 1)
		new_idx = 1;
	if (new_idx > max)
		new_idx = max;
	*final_idx = new_idx;
	if (new_idx == old)
		return 1;

	sqlite3_stmt* stmt = NULL;
	int rc;

	if (sqlite3_exec(DB, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
		return 0;

	if (sqlite3_prepare_v2(DB,
						   "UPDATE roles SET idx = -1 "
						   "WHERE \"space-id\" = ? AND id = ?",
						   -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, rid, -1, SQLITE_STATIC);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	const char* shift =
		new_idx > old ? "UPDATE roles SET idx = idx - 1 "
						"WHERE \"space-id\" = ?1 AND idx > ?2 AND idx <= ?3"
					  : "UPDATE roles SET idx = idx + 1 "
						"WHERE \"space-id\" = ?1 AND idx >= ?3 AND idx < ?2";
	if (sqlite3_prepare_v2(DB, shift, -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, sid, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 2, old);
	sqlite3_bind_int(stmt, 3, new_idx);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	if (sqlite3_prepare_v2(DB,
						   "UPDATE roles SET idx = ? "
						   "WHERE \"space-id\" = ? AND id = ?",
						   -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_int(stmt, 1, new_idx);
	sqlite3_bind_text(stmt, 2, sid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, rid, -1, SQLITE_STATIC);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	if (sqlite3_exec(DB, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
		goto fail;
	return 1;

fail:
	sqlite3_finalize(stmt);
	sqlite3_exec(DB, "ROLLBACK", NULL, NULL, NULL);
	return 0;
}
int AreFriends(const char* user1, const char* user2) {
	const char* sql = "SELECT 1 FROM friendship "
					  "WHERE (sender = ? AND accepter = ?) "
					  "   OR (accepter = ? AND sender = ?) "
					  "LIMIT 1";

	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_text(stmt, 1, user1, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, user2, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, user2, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 4, user1, -1, SQLITE_STATIC);

	int friends = sqlite3_step(stmt) == SQLITE_ROW;

	sqlite3_finalize(stmt);
	return friends;
}
int IsUserNameExisting(const char* user) {
	const char* sql = "SELECT 1 FROM users "
					  "WHERE name = ?";

	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_text(stmt, 1, user, -1, SQLITE_STATIC);

	int real = sqlite3_step(stmt) == SQLITE_ROW;

	sqlite3_finalize(stmt);
	return real;
}
int IsSpaceNameExisting(const char* space) {
	const char* sql = "SELECT 1 FROM spaces "
					  "WHERE name = ?";

	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_text(stmt, 1, space, -1, SQLITE_STATIC);

	int real = sqlite3_step(stmt) == SQLITE_ROW;

	sqlite3_finalize(stmt);
	return real;
}
cJSON* CreateFriendsListJSONFromUserID(const char* id) {
	const char* sql = "SELECT sender, accepter FROM friendship WHERE sender "
					  "= ? OR accepter = ?";
	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK) {
		return 0;
	}

	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, id, -1, SQLITE_STATIC);

	cJSON* array = cJSON_CreateArray();
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		char* p1 = sqlite3_column_text(stmt, 0);
		char* p2 = sqlite3_column_text(stmt, 1);
		char* friend;
		if (strcmp(p1, id) != 0) {
			friend = p1;
		} else if (strcmp(p2, id) != 0) {
			friend = p2;
		} else {
			return NULL;
		}
		cJSON* userObj;
		if (CreateUserJSONFromID(friend, &userObj)) {
			cJSON_AddItemToArray(array, userObj);
		}
	}
	sqlite3_finalize(stmt);
	return array;
}
static cJSON* CreateMembersArray(cJSON* obj, YampUser* const* people, int n) {
	cJSON* arr = cJSON_AddArrayToObject(obj, "members");
	if (!arr)
		return NULL;

	for (int i = 0; i < n; i++) {
		cJSON* u = CreateUserJSON(people[i]);
		if (!u || !cJSON_AddItemToArray(arr, u)) {
			cJSON_Delete(u);
			return NULL;
		}
	}
	return arr;
}

void FreeChannelMembers(YampChannel* c) {
	if (!c)
		return;
	for (int i = 0; i < c->npeople; i++)
		FreeUserObject(c->people[i]);
	free(c->people);
	free(c);
}
int CreateConvListFromUserID(const char* id, cJSON** output) {
	static const char* dm_sql = "SELECT starter, recipient FROM dm "
								"WHERE starter = ?1 OR recipient = ?1";
	static const char* gc_sql =
		"SELECT \"gc-id\" FROM \"user-gc\" WHERE \"user-id\" = ?1";
	static const char* mem_sql =
		"SELECT \"user-id\" FROM \"user-gc\" WHERE \"gc-id\" = ?1";

	cJSON* array = cJSON_CreateArray();
	if (!array)
		return 0;

	sqlite3_stmt *st = NULL, *ms = NULL;
	YampChannel* conv = NULL;
	int rc;

	conv = calloc(1, sizeof *conv);
	if (!conv)
		goto fail;
	conv->people = calloc(2, sizeof(YampUser*));
	if (!conv->people)
		goto fail;
	conv->type = YAMP_DM;
	conv->npeople = 2;

	if (sqlite3_prepare_v2(DB, dm_sql, -1, &st, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(st, 1, id, -1, SQLITE_STATIC);

	while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
		const char* a = (const char*)sqlite3_column_text(st, 0);
		const char* b = (const char*)sqlite3_column_text(st, 1);
		if (!a || !b)
			continue;

		if (CreateUserObjectFromID(a, &conv->people[0]) &&
			CreateUserObjectFromID(b, &conv->people[1])) {
			char* id = MakeDMChannel(a, b);
			strcpy(conv->id, id);
			free(id);
			cJSON* obj = CreateChannelJSON(conv);
			if (obj && !cJSON_AddItemToArray(array, obj))
				cJSON_Delete(obj);
		}
		FreeUserObject(conv->people[0]);
		conv->people[0] = NULL;
		FreeUserObject(conv->people[1]);
		conv->people[1] = NULL;
	}
	if (rc != SQLITE_DONE)
		goto fail;
	sqlite3_finalize(st);
	st = NULL;
	FreeChannelObject(conv);
	conv = NULL;

	if (sqlite3_prepare_v2(DB, gc_sql, -1, &st, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(st, 1, id, -1, SQLITE_STATIC);

	while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
		const char* gid = (const char*)sqlite3_column_text(st, 0);
		if (!gid)
			continue;
		YampChannel* gc = CreateChannelObjectFromID(gid);
		if (!gc)
			continue;
		cJSON* gc_json = CreateChannelJSON(gc);
		cJSON_AddItemToArray(array, gc_json);
		FreeChannelObject(gc);
	}
	if (rc != SQLITE_DONE)
		goto fail;

	sqlite3_finalize(st);
	*output = array;
	return 1;

fail:
	fprintf(stderr, "CreateConvListFromUserID failed: %s\n",
			sqlite3_errmsg(DB));
	sqlite3_finalize(ms);
	sqlite3_finalize(st);
	FreeChannelMembers(conv);
	cJSON_Delete(array);
	return 0;
}


void FreeSpaceArray(YampSpace** arr, int n) {
	for (int i = 0; i < n; i++)
		FreeSpaceObject(arr[i]);
	free(arr);
}

/*****************************************************************
	int ListSpaceObjectsFromUserIDEx
	@param uid		User whose joined spaces are listed
	@param with		YAMP_SPACE_WITH_* flags
	@param out		Heap array of YampSpace*, ordered by the user's
					space position (FreeSpaceArray as the caller)
	@return count, or -1 on error
*****************************************************************/
int ListSpaceObjectsFromUserIDEx(const char* uid, uint32_t with,
								 YampSpace*** out) {
	const char* sql = "SELECT \"space-id\" FROM \"user-space\" "
					  "WHERE \"user-id\" = ? ORDER BY \"pos\" ASC";
	sqlite3_stmt* stmt;
	*out = NULL;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);

	YampSpace** arr = NULL;
	int n = 0, cap = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		const char* sid = (const char*)sqlite3_column_text(stmt, 0);
		if (!sid)
			continue;
		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			YampSpace** g = realloc(arr, cap * sizeof *arr);
			if (!g)
				goto fail;
			arr = g;
		}
		YampSpace* s = CreateSpaceObjectFromIDEx(sid, uid, with);
		if (!s)
			continue; // dangling membership row, skip it
		arr[n++] = s;
	}
	sqlite3_finalize(stmt);
	*out = arr;
	return n;

fail:
	FreeSpaceArray(arr, n);
	sqlite3_finalize(stmt);
	return -1;
}

cJSON* CreateSpacesArrayJSON(YampSpace* const* spaces, int n) {
	cJSON* arr = cJSON_CreateArray();
	if (!arr)
		return NULL;
	for (int i = 0; i < n; i++) {
		cJSON* o = CreateSpaceJSON(spaces[i]);
		if (!o || !cJSON_AddItemToArray(arr, o)) {
			cJSON_Delete(o);
			cJSON_Delete(arr);
			return NULL;
		}
	}
	return arr;
}

cJSON* CreateSpacesListJSONFromIDEx(const char* id, const char* viewer,
									uint32_t with) {
	YampSpace** spaces;
	int n = ListSpaceObjectsFromUserIDEx(id, with, &spaces);
	if (n < 0)
		return NULL;
	cJSON* arr = CreateSpacesArrayJSON(spaces, n);
	FreeSpaceArray(spaces, n);
	return arr;
}

// The user is their own viewer here, with every flag on
cJSON* CreateSpacesListJSONFromID(const char* id) {
	return CreateSpacesListJSONFromIDEx(id, id,
										YAMP_SPACE_WITH_CHANNELS |
											YAMP_SPACE_WITH_ROLES |
											YAMP_SPACE_WITH_PERMS);
}

typedef struct {
	char* id;
	char* name;
	char* parent;
	cJSON* item;
} ChannelRow;
static ChannelRow* FindRowByID(ChannelRow* rows, size_t count, const char* id) {
	for (size_t i = 0; i < count; i++) {
		if (rows[i].id && strcmp(rows[i].id, id) == 0) {
			return &rows[i];
		}
	}
	return NULL;
}

int CreateUserSelfJSONFromID(char* name, cJSON** output) {
	CreateUserJSONFromID(name, output);
	return 1;
}
int CreateUserSelfJSONFromUsername(char* name, cJSON** output) {
	char* id = GetUserIDFromName(name);
	if (!id) {
		return 0;
	}
	CreateUserSelfJSONFromID(id, output);
	free(id);
	return 1;
}

cJSON* ListSpaceMembersJSONFromID(char* id) {
	const char* sql =
		"SELECT \"user-id\" FROM \"user-space\" WHERE \"space-id\" = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);

	cJSON* members = cJSON_CreateArray();

	for (int rc = sqlite3_step(stmt); rc == SQLITE_ROW;
		 rc = sqlite3_step(stmt)) {
		cJSON* tmp;
		CreateUserJSONFromID(sqlite3_column_text(stmt, 0), &tmp);
		cJSON_AddItemToArray(members, tmp);
	}

	sqlite3_finalize(stmt);
	return members;
}
int IsInChannelID(const YampUser* usr, char* id) {
	int type = GetChannelTypeFromID(id);
	if (YAMP_IS_SPACE_TYPE(type)) {
		return IsInSpaceViaUserID(usr->id, GetSpaceFromChannelID(id));
	}
	switch (type) {
	case YAMP_GC:
		return IsInGC(usr->id, id);
	case YAMP_DM: {
		char* sep = strchr(id, '|');
		if (!sep)
			return 0;

		size_t ulen = strlen(usr->id);
		size_t alen = (size_t)(sep - id);

		if (alen == ulen && memcmp(id, usr->id, ulen) == 0)
			return 1;
		return strcmp(sep + 1, usr->id) == 0;
	}
	default:
		return 0;
	}
}
int IsInChannel(const YampUser* usr, const YampChannel* ch) {
	if (!usr || !ch)
		return 0;

	if (YAMP_IS_SPACE_TYPE(ch->type))
		return IsInSpaceViaUserID(usr->id, GetSpaceFromChannelID(ch->id));

	switch (ch->type) {
	case YAMP_GC:
		return IsInGC(usr->id, ch->id);

	case YAMP_DM: {
		if (ch->npeople) {
			YampUser* const* people = ch->people;
			for (int i = 0; i < ch->npeople; i++)
				if (people[i] && strcmp(people[i]->id, usr->id) == 0)
					return 1;
			return 0;
		}

		char* sep = strchr(ch->id, '|');
		if (!sep)
			return 0;

		size_t ulen = strlen(usr->id);
		size_t alen = (size_t)(sep - ch->id);

		if (alen == ulen && memcmp(ch->id, usr->id, ulen) == 0)
			return 1;
		return strcmp(sep + 1, usr->id) == 0;
	}

	default:
		return 0;
	}
}
int ListSpaceMembersObjectsFromID(char* id, YampUser*** out) {
	const char* sql =
		"SELECT \"user-id\" FROM \"user-space\" WHERE \"space-id\" = ?";
	sqlite3_stmt* stmt;
	*out = NULL;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);

	int n = 0, cap = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		const char* uid = (const char*)sqlite3_column_text(stmt, 0);
		if (!uid)
			continue;
		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			YampUser** g = realloc(*out, cap * sizeof(YampUser*));
			if (!g) {
				for (int i = 0; i < n; i++)
					FreeUserFields((*out)[i]);
				free(*out);
				*out = NULL;
				sqlite3_finalize(stmt);
				return 0;
			}
			*out = g;
		}
		if (CreateUserObjectFromID(uid, &(*out)[n]))
			n++;
	}
	sqlite3_finalize(stmt);
	return n;
}
char* GetSpaceFromChannelID(char* channel_id) {
	const char* sql = "SELECT \"space\" FROM \"channels\" WHERE "
					  "\"id\" = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, channel_id, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		char* str = strdup(sqlite3_column_text(stmt, 0));
		sqlite3_finalize(stmt);
		return str;
	}
	sqlite3_finalize(stmt);
	return NULL;
}
int JoinSpaceViaInvite(const char* user_id, const char* code,
					   char** space_out) {
	*space_out = NULL;
	char* space_id = NULL;
	sqlite3_stmt* stmt = NULL;
	int uses = 0;
	int err = 4;

	if (sqlite3_exec(DB, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
		return 4;

	if (sqlite3_prepare_v2(
			DB, "SELECT space, uses FROM \"space-invites\" WHERE code = ?", -1,
			&stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, code, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) != SQLITE_ROW) {
		sqlite3_finalize(stmt);
		err = 10;
		goto fail;
	}
	space_id = strdup((const char*)sqlite3_column_text(stmt, 0));
	uses = sqlite3_column_int(stmt, 1);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (!space_id)
		goto fail;

	if (IsInSpaceViaUserID((char*)user_id, space_id)) {
		err = 14;
		goto fail;
	}

	const char* msql =
		"INSERT INTO \"user-space\" (\"user-id\", \"space-id\", \"pos\") "
		"VALUES (?1, ?2, COALESCE((SELECT MAX(\"pos\") + 1 FROM "
		"\"user-space\" WHERE \"user-id\" = ?1), 0))";
	if (sqlite3_prepare_v2(DB, msql, -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, user_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, space_id, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	if (uses > 0) {
		const char* usql =
			uses == 1
				? "DELETE FROM \"space-invites\" WHERE code = ?"
				: "UPDATE \"space-invites\" SET uses = uses - 1 WHERE code = ?";
		if (sqlite3_prepare_v2(DB, usql, -1, &stmt, NULL) != SQLITE_OK)
			goto fail;
		sqlite3_bind_text(stmt, 1, code, -1, SQLITE_STATIC);
		rc = sqlite3_step(stmt);
		sqlite3_finalize(stmt);
		stmt = NULL;
		if (rc != SQLITE_DONE)
			goto fail;
	}

	if (sqlite3_exec(DB, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
		goto fail;
	*space_out = space_id;
	return 0;

fail:
	sqlite3_exec(DB, "ROLLBACK", NULL, NULL, NULL);
	free(space_id);
	return err;
}

int IsInSpaceViaUserID(char* userid, char* spaceid) {
	if (!(userid && spaceid)) {
		return 0; // It can be paired with GetSpaceFromChannelID without checks
				  // thanks to this
	}
	const char* sql = "SELECT 1 FROM \"user-space\" WHERE "
					  "\"space-id\" = ? AND \"user-id\" = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, spaceid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, userid, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		sqlite3_finalize(stmt);
		return 1;
	}
	sqlite3_finalize(stmt);
	return 0;
}
YampMessage* AllocMessageType(YampMessage msg) {
	YampMessage* heapmsg = malloc(sizeof(YampMessage));
	*heapmsg = msg;
	heapmsg->type = msg.type;
	heapmsg->content = dup0(msg.content);
	return heapmsg;
}
YampAttachment* DupAttachmentObject(YampAttachment* attachment) {
	YampAttachment* ret = malloc(sizeof(*ret));
	*ret = *attachment;
	ret->url = dup0(attachment->url);
	ret->mime = dup0(attachment->mime);
	ret->filename = dup0(attachment->filename);
	return ret;
}
int ListAttachmentObjectsForID(char* msg_id, YampAttachment*** out) {
	const char* sql = "SELECT url,mime,filename FROM attachments WHERE "
					  "\"msg-id\"=? ORDER BY idx";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, msg_id, -1, SQLITE_STATIC);

	YampAttachment** attachements = NULL;
	int nAttachements = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		attachements = realloc(attachements,
							   sizeof(YampAttachment*) * (nAttachements + 1));
		YampAttachment attachement;
		attachement.url = (sqlite3_column_text(stmt, 0));
		attachement.mime = (sqlite3_column_text(stmt, 1));
		attachement.filename =
			(sqlite3_column_text(stmt, 2) ? sqlite3_column_text(stmt, 2)
										  : sqlite3_column_text(stmt, 0));
		attachements[nAttachements] = DupAttachmentObject(&attachement);
		nAttachements++;
	}
	sqlite3_finalize(stmt);
	*out = attachements;
	return nAttachements;
}
cJSON* CreateAttachmentJSON(YampAttachment* attachment) {
	cJSON* obj = cJSON_CreateObject();
	cJSON_AddStringToObject(obj, "url", attachment->url);
	cJSON_AddStringToObject(obj, "mime", attachment->mime);
	cJSON_AddStringToObject(obj, "filename", attachment->filename);
	return obj; // very meowsome
}
void FreeAttachmentTypeFields(YampAttachment* attach) {
	free(attach->url);
	free(attach->mime);
	free(attach->filename);
}
void FreeAttachmentObject(YampAttachment* attach) {
	FreeAttachmentTypeFields(attach);
	free(attach);
}
YampAttachment* ParseAttachmentJSON(cJSON* json) {
	const char* mime = cJSON_GetStringValue(cJSON_GetObjectItem(json, "mime"));
	const char* url = cJSON_GetStringValue(cJSON_GetObjectItem(json, "url"));
	const char* filename =
		cJSON_GetStringValue(cJSON_GetObjectItem(json, "filename"));
	if (!filename) {
		filename = url;
	}
	if (!mime || !url)
		return NULL;
	YampAttachment tmp = {
		.mime = (char*)mime, .url = (char*)url, .filename = (char*)filename};
	return DupAttachmentObject(&tmp);
}
cJSON* ListAttachmentsJSON(char* msg_id) {
	YampAttachment** list;
	int nlist = ListAttachmentObjectsForID(msg_id, &list);
	cJSON* arr = cJSON_CreateArray();
	for (int i = 0; i < nlist; i++) {
		cJSON_AddItemToArray(arr, CreateAttachmentJSON(list[i]));
		FreeAttachmentObject(list[i]);
	}
	free(list);
	return arr;
}
int InsertAttachmentForMessageID(char* msg_id, YampAttachment* att) {
	const char* sql =
		"INSERT INTO attachments(\"msg-id\",url,idx,mime,filename) "
		"VALUES(?1,?2,(SELECT COALESCE(MAX(idx)+1,0) FROM "
		"attachments WHERE \"msg-id\"=?1),?3, ?4) "
		"RETURNING idx";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return -1;

	sqlite3_bind_text(stmt, 1, msg_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, att->url, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, att->mime, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 4, att->filename, -1, SQLITE_STATIC);

	int idx = -1;
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		idx = sqlite3_column_int(stmt, 0);
		if (sqlite3_step(stmt) != SQLITE_DONE)
			idx = -1;
	}
	sqlite3_finalize(stmt);
	return idx;
}
int MessageExists(const char* msg_id) {
	if (!msg_id)
		return 0;

	const char* sql = "SELECT 1 FROM \"messages\" WHERE \"id\" = ? LIMIT 1";
	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_text(stmt, 1, msg_id, -1, SQLITE_STATIC);

	int exists = sqlite3_step(stmt) == SQLITE_ROW;

	sqlite3_finalize(stmt);
	return exists;
}
/*********************************************************
 * GetMessageAuthorID
 * @return the author's user ID, or NULL if the message
 *         doesn't exist (HEAP! FREE THIS AS THE CALLER)
 *********************************************************/
char* GetMessageAuthorID(const char* msg_id) {
	if (!msg_id)
		return NULL;

	const char* sql = "SELECT \"author\" FROM \"messages\" WHERE \"id\" = ?";
	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return NULL;

	sqlite3_bind_text(stmt, 1, msg_id, -1, SQLITE_STATIC);

	char* author = NULL;
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		const char* a = (const char*)sqlite3_column_text(stmt, 0);
		if (a)
			author = strdup(a);
	}

	sqlite3_finalize(stmt);
	return author;
}
void FreeMentionObject(YampMention* mention) {
	if (!mention) {
		return;
	}
	free(mention);
}
void FreeMentionArray(YampMention** mentions, int n) {
	for (int i = 0; i < n; i++) {
		FreeMentionObject(mentions[i]);
	}
	free(mentions);
}
YampMention* DupMentionObject(YampMention* mention) {
	YampMention* heapmtn = malloc(sizeof(*heapmtn));
	*heapmtn = *mention;
	return heapmtn;
}
int ListMentionObjects(char* msg_id, YampMention*** out) {
	const char* sql = "SELECT \"user-id\",\"msg-id\" FROM mentions WHERE "
					  "\"msg-id\"=? ORDER BY idx";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, msg_id, -1, SQLITE_STATIC);

	YampMention** mentions = NULL;
	int nMentions = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		mentions = realloc(mentions, sizeof(YampMention*) * (nMentions + 1));
		YampMention mention;
		strncpy(mention.uid, sqlite3_column_text(stmt, 0),
				sizeof(mention.uid) - 1);
		strncpy(mention.mid, sqlite3_column_text(stmt, 1),
				sizeof(mention.mid) - 1);
		mentions[nMentions] = DupMentionObject(&mention);
		nMentions++;
	}
	sqlite3_finalize(stmt);
	*out = mentions;
	return nMentions;
}
int InsertMention(YampMention* mention) {
	if (!mention)
		return -1;

	const char* sql =
		"INSERT OR IGNORE INTO mentions(\"msg-id\",idx,\"user-id\") "
		"VALUES(?1,(SELECT COALESCE(MAX(idx)+1,0) FROM mentions "
		"WHERE \"msg-id\"=?1),?2) RETURNING idx";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(stmt, 1, mention->mid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, mention->uid, -1, SQLITE_STATIC);

	int idx = -1;
	if (sqlite3_step(stmt) ==
		SQLITE_ROW) { // an ignored duplicate returns no row
		idx = sqlite3_column_int(stmt, 0);
		if (sqlite3_step(stmt) != SQLITE_DONE)
			idx = -1;
	}
	sqlite3_finalize(stmt);
	return idx;
}
cJSON* CreateMentionJSON(YampMention* mention) {
	cJSON* obj = cJSON_CreateObject();
	cJSON_AddStringToObject(obj, "user_id", mention->uid);
	cJSON_AddStringToObject(obj, "message_id", mention->mid);
	return obj; // very meowsome
}
cJSON* ListMentionsJSON(char* msg_id) {
	YampMention** list;
	int nlist = ListMentionObjects(msg_id, &list);
	cJSON* arr = cJSON_CreateArray();
	for (int i = 0; i < nlist; i++) {
		cJSON_AddItemToArray(arr, CreateMentionJSON(list[i]));
		FreeMentionObject(list[i]);
	}
	free(list);
	return arr;
}
int InsertReactionForMessageID(const char* msg_id, const char* user_id,
							   const char* codepoint) {
	if (!msg_id || !user_id || !codepoint)
		return -1;
	size_t cl = strlen(codepoint);
	if (cl == 0 || cl > 64)
		return -1;

	const char* sql =
		"INSERT OR IGNORE INTO reactions(\"msg-id\",idx,\"user-id\",codepoint) "
		"VALUES(?1,(SELECT COALESCE(MAX(idx)+1,0) FROM reactions "
		"WHERE \"msg-id\"=?1),?2,?3) RETURNING idx";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(stmt, 1, msg_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, user_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, codepoint, -1, SQLITE_STATIC);

	int idx = -1;
	if (sqlite3_step(stmt) ==
		SQLITE_ROW) { // an ignored duplicate returns no row
		idx = sqlite3_column_int(stmt, 0);
		if (sqlite3_step(stmt) != SQLITE_DONE)
			idx = -1;
	}
	sqlite3_finalize(stmt);
	return idx;
}

int RemoveReaction(const char* msg_id, const char* user_id,
				   const char* codepoint) {
	const char* sql = "DELETE FROM reactions WHERE \"msg-id\"=? AND "
					  "\"user-id\"=? AND codepoint=?";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, msg_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, user_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, codepoint, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	int removed = (rc == SQLITE_DONE) ? sqlite3_changes(DB) : 0;
	sqlite3_finalize(stmt);
	return removed > 0;
}

void DeleteReactionsForMessageID(const char* msg_id) {
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, "DELETE FROM reactions WHERE \"msg-id\"=?", -1,
						   &stmt, NULL) != SQLITE_OK)
		return;
	sqlite3_bind_text(stmt, 1, msg_id, -1, SQLITE_STATIC);
	sqlite3_step(stmt);
	sqlite3_finalize(stmt);
}
void FreeReactionObject(YampReaction* r) {
	if (!r)
		return;
	FreeUserObject(r->user);
	free(r->codepoint);
	free(r);
}
void FreeReactionArray(YampReaction** arr, int n) {
	for (int i = 0; i < n; i++)
		FreeReactionObject(arr[i]);
	free(arr);
}

int ListReactionObjectsForID(const char* msg_id, YampReaction*** out) {
	const char* sql = "SELECT \"user-id\",codepoint FROM reactions "
					  "WHERE \"msg-id\"=? ORDER BY idx";
	sqlite3_stmt* stmt;
	*out = NULL;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, msg_id, -1, SQLITE_STATIC);

	YampReaction** arr = NULL;
	int n = 0, cap = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		const char* uid = (const char*)sqlite3_column_text(stmt, 0);
		const char* cp = (const char*)sqlite3_column_text(stmt, 1);
		if (!uid || !cp)
			continue;

		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			YampReaction** g = realloc(arr, cap * sizeof *arr);
			if (!g) {
				FreeReactionArray(arr, n);
				sqlite3_finalize(stmt);
				return 0;
			}
			arr = g;
		}
		YampReaction* r = calloc(1, sizeof *r);
		if (!r) {
			free(r);
			FreeReactionArray(arr, n);
			sqlite3_finalize(stmt);
			return 0;
		}
		snprintf(r->msg_id, sizeof r->msg_id, "%s", msg_id);
		CreateUserObjectFromID(uid, &r->user);
		r->codepoint = strdup(cp);
		arr[n++] = r;
	}
	sqlite3_finalize(stmt);
	*out = arr;
	return n;
}

cJSON* CreateReactionJSON(const YampReaction* r) {
	cJSON* obj = cJSON_CreateObject();
	if (!obj)
		return NULL;
	cJSON_AddStringToObject(obj, "user_id", r->user->id);
	cJSON_AddStringToObject(obj, "codepoint", r->codepoint);
	return obj;
}

void FreeMessageFields(YampMessage* msg) {
	if (!msg)
		return;
	FreeUserObject(msg->author);
	free(msg->content);
	msg->content = NULL;
	if (msg->reply) {
		FreeMessageObject(msg->reply);
		msg->reply = NULL;
	}
	for (int i = 0; i < msg->nAttachments; i++) {
		FreeAttachmentObject(msg->attachments[i]);
	}
	for (int i = 0; i < msg->nMentions; i++) {
		FreeMentionObject(msg->mentions[i]);
	}
	free(msg->attachments);
	msg->attachments = NULL;
	msg->nAttachments = 0;
	free(msg->mentions);
	msg->mentions = NULL;
	msg->nMentions = 0;
}

void FreeMessageObject(YampMessage* msg) {
	if (!msg)
		return;
	FreeMessageFields(msg);
	free(msg);
}
YampMessage* CreateMessageTypeFromID(char* id) {
	if (id == NULL) {
		return NULL;
	}
	const char* sql =
		"SELECT "
		"\"author\",\"content\",\"id\",\"type\",\"reply\",\"timestamp\","
		"\"channel\" FROM \"messages\" WHERE \"id\" = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		YampMessage msg = {0};
		CreateUserObjectFromID(sqlite3_column_text(stmt, 0), &msg.author);
		msg.content = sqlite3_column_text(stmt, 1);
		strcpy(msg.id, sqlite3_column_text(stmt, 2));
		msg.type = sqlite3_column_int(stmt, 3);
		msg.reply = CreateMessageTypeFromID(sqlite3_column_text(stmt, 4));
		msg.timestamp = sqlite3_column_int(stmt, 5);
		YampAttachment** attachments;
		int nAttachments = ListAttachmentObjectsForID(id, &attachments);
		msg.attachments = attachments;
		msg.nAttachments = nAttachments;
		YampMention** mentions;
		int nMentions = ListMentionObjects(id, &mentions);
		msg.mentions = mentions;
		msg.nMentions = nMentions;
		strcpy(msg.channel, sqlite3_column_text(stmt, 6));
		YampMessage* heapmsg = AllocMessageType(msg);
		sqlite3_finalize(stmt);
		return heapmsg;
	} else {
		sqlite3_finalize(stmt);
	}
	return NULL;
}
int DeleteMessage(char* id) {
	if (id == NULL) {
		return 0;
	}
	const char* sql = "DELETE FROM \"messages\" WHERE \"id\" = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_DONE) {
		sqlite3_finalize(stmt);
		return 1;
	} else {
		sqlite3_finalize(stmt);
	}
	return 0;
}
cJSON* CreateMessageObject(YampMessage* msg) {
	cJSON* object = cJSON_CreateObject();
	cJSON* author = CreateUserJSON(msg->author);
	cJSON_AddItemToObject(object, "author", author);
	cJSON_AddStringToObject(object, "content", msg->content);
	cJSON_AddStringToObject(object, "channel", msg->channel);
	if (msg->reply) {
		cJSON_AddItemToObject(object, "reply", CreateMessageObject(msg->reply));
	}
	cJSON_AddStringToObject(object, "id", msg->id);
	cJSON_AddNumberToObject(object, "timestamp", msg->timestamp);
	cJSON_AddNumberToObject(object, "type", msg->type);
	if (msg->attachments && msg->nAttachments) {
		cJSON_AddItemToObject(object, "attachments",
							  ListAttachmentsJSON(msg->id));
	}
	if (msg->reactions && msg->nReactions) {
		// do the json thing first and call here
	}
	if (msg->mentions && msg->nMentions) {
		cJSON_AddItemToObject(object, "mentions", ListMentionsJSON(msg->id));
	}
	return object;
}
void InsertMessage(YampMessage* msg) {
	const char* sql = "INSERT INTO \"messages\" "
					  "(\"author\",\"content\",\"id\",\"type\",\"reply\","
					  "\"timestamp\",\"channel\") VALUES (?, ?, ?, ?, ?, ?, ?)";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, msg->author->id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, msg->content, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, msg->id, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 4, msg->type);
	if (msg->reply) {
		sqlite3_bind_text(stmt, 5, msg->reply->id, -1, SQLITE_STATIC);
	} else {
		sqlite3_bind_null(stmt, 5);
	}
	sqlite3_bind_int(stmt, 6, msg->timestamp);
	sqlite3_bind_text(stmt, 7, msg->channel, -1, SQLITE_STATIC);
	sqlite3_step(stmt);
	sqlite3_finalize(stmt);

	if (msg->attachments && msg->nAttachments) {
		for (int i = 0; i < msg->nAttachments; i++) {
			InsertAttachmentForMessageID(msg->id, msg->attachments[i]);
		}
	}
	if (msg->mentions && msg->nMentions) {
		for (int i = 0; i < msg->nMentions; i++) {
			if (strcmp(msg->mentions[i]->mid, msg->id) != 0) {
				continue; // someones attempting to spoof msg ids?
			}
			InsertMention(msg->mentions[i]);
		}
	}
}
YampChannel* BuildDMConv(const char* a, const char* b) {
	YampChannel* conv = calloc(1, sizeof *conv);
	if (!conv)
		return NULL;
	conv->people = calloc(2, sizeof(YampUser*));
	if (!conv->people) {
		free(conv);
		return NULL;
	}
	conv->type = YAMP_DM;
	conv->npeople = 2;
	if (!CreateUserObjectFromID(a, &conv->people[0]) ||
		!CreateUserObjectFromID(b, &conv->people[1])) {
		FreeUserObject(conv->people[0]); // NULL-safe
		free(conv->people);
		free(conv);
		return NULL;
	}
	return conv;
}

void FreeDMConv(YampChannel* conv) {
	if (!conv)
		return;
	FreeUserObject(conv->people[0]);
	FreeUserObject(conv->people[1]);
	free(conv->people);
	free(conv);
}
char* CreateDM(char* starter, char* recipient) {
	if (!starter || !recipient || strcmp(starter, recipient) == 0)
		return NULL;

	char* id = MakeDMChannel(starter, recipient);
	if (!id)
		return NULL;

	sqlite3_stmt* stmt = NULL;
	int rc;

	if (sqlite3_exec(DB, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
		goto fail_noroll;

	int had = HasDMs((char*)starter, (char*)recipient);
	if (!had) {
		if (!RegisterUnifiedChannel(id, 0)) {
			goto fail;
		}
		if (sqlite3_prepare_v2(
				DB,
				"INSERT INTO \"dm\" (\"starter\", \"recipient\") VALUES (?, ?)",
				-1, &stmt, NULL) != SQLITE_OK)
			goto fail;
		sqlite3_bind_text(stmt, 1, starter, -1, SQLITE_STATIC);
		sqlite3_bind_text(stmt, 2, recipient, -1, SQLITE_STATIC);
		rc = sqlite3_step(stmt);
		sqlite3_finalize(stmt);
		stmt = NULL;
		if (rc != SQLITE_DONE)
			goto fail;
	}

	if (sqlite3_exec(DB, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
		goto fail;
	return id;

fail:
	free(id);
	sqlite3_finalize(stmt);
	sqlite3_exec(DB, "ROLLBACK", NULL, NULL, NULL);
	return NULL;
fail_noroll:
	free(id);
	return NULL;
}

int HasDMs(char* starter, char* recipient) {
	const char* sql =
		"SELECT 1 FROM \"dm\" WHERE (\"starter\" = ? AND \"recipient\" = ?) OR "
		"(\"starter\" = ? AND \"recipient\" = ?)";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, starter, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, recipient, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, recipient, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 4, starter, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		sqlite3_finalize(stmt);
		return 1;
	}
	sqlite3_finalize(stmt);
	return 0;
}
char* JoinUsernames(const YampUser* people, int n) {
	size_t len = 1;
	for (int i = 0; i < n; i++) {
		const char* nm =
			people[i].displayname ? people[i].displayname : people[i].username;
		len += strlen(nm) + (i ? 2 : 0);
	}

	char* out = malloc(len);
	if (!out)
		return NULL;

	char* p = out;
	for (int i = 0; i < n; i++) {
		const char* nm =
			people[i].displayname ? people[i].displayname : people[i].username;
		if (i) {
			*p++ = ',';
			*p++ = ' ';
		}
		size_t l = strlen(nm);
		memcpy(p, nm, l);
		p += l;
	}
	*p = '\0';
	return out;
}
// Returns the newest message id in a channel, or NULL if it has none
// HEAP! free as the caller!!!!!! AAAA
char* GetLastMessageID(const char* channel_id) {
	if (!channel_id)
		return NULL;

	const char* sql = "SELECT \"id\" FROM \"messages\" WHERE \"channel\" = ? "
					  "ORDER BY \"timestamp\" DESC, rowid DESC LIMIT 1";
	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return NULL;
	sqlite3_bind_text(stmt, 1, channel_id, -1, SQLITE_STATIC);

	char* out = NULL;
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		const char* s = (const char*)sqlite3_column_text(stmt, 0);
		if (s)
			out = strdup(s);
	}
	sqlite3_finalize(stmt);
	return out;
}
uint64_t GetChannelTypeFromID(const char* id) {
	const char* sql = "SELECT type FROM unified_channels WHERE id=?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	if (rc != SQLITE_ROW) {
		sqlite3_finalize(stmt);
		return -1;
	}
	int type = sqlite3_column_int(stmt, 0);
	sqlite3_finalize(stmt);
	return type;
}
int RegisterUnifiedChannel(char* id, int type) {
	sqlite3_stmt* stmt = NULL;
	if (sqlite3_prepare_v2(
			DB, "INSERT INTO unified_channels (id, type) VALUES (?, ?)", -1,
			&stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_reset(stmt);
	sqlite3_clear_bindings(stmt);
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 2, type);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return rc == SQLITE_DONE;
}
int UnregisterUnifiedChannel(char* id) {
	sqlite3_stmt* stmt = NULL;
	if (sqlite3_prepare_v2(DB, "DELETE FROM unified_channels WHERE id=?", -1,
						   &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_reset(stmt);
	sqlite3_clear_bindings(stmt);
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return rc == SQLITE_DONE;
}
// A version meant for stuff that have opaque IDs, has generation & retry logic
// due to that
int RegisterUnifiedChannel_GenRetry(char** id, int type) {
	*id = NULL;
	char buf[13];
	sqlite3_stmt* stmt = NULL;
	if (sqlite3_prepare_v2(
			DB, "INSERT INTO unified_channels (id, type) VALUES (?, ?)", -1,
			&stmt, NULL) != SQLITE_OK)
		return 0;

	int rc = SQLITE_ERROR;
	for (int attempt = 0; attempt < 8; attempt++) {
		if (!GenerateID_Inline(buf))
			break;
		sqlite3_reset(stmt);
		sqlite3_clear_bindings(stmt);
		sqlite3_bind_text(stmt, 1, buf, -1, SQLITE_STATIC);
		sqlite3_bind_int(stmt, 2, type);
		rc = sqlite3_step(stmt);
		if (rc != SQLITE_CONSTRAINT)
			break;
	}
	sqlite3_finalize(stmt);
	if (rc != SQLITE_DONE)
		return 0;
	*id = strdup(buf);
	return *id != NULL;
}
YampChannel* CreateDMChannelObjectFromID(const char* id) {
	const char* delim = strchr(id, '|');
	if (!delim || delim == id || delim[1] == '\0')
		return NULL;

	size_t len1 = (size_t)(delim - id);
	char* usr1 = strndup(id, len1);
	char* usr2 = strdup(delim + 1);
	YampChannel* ch = calloc(1, sizeof *ch);
	if (!usr1 || !usr2 || !ch)
		goto fail;

	ch->people = calloc(2, sizeof(YampUser*));
	if (!ch->people)
		goto fail;

	snprintf(ch->id, sizeof ch->id, "%s", id);
	ch->type = YAMP_DM;
	ch->last_msg = GetLastMessageID(id);
	ch->npeople = 2;

	if (!CreateUserObjectFromID(usr1, &ch->people[0]) ||
		!CreateUserObjectFromID(usr2, &ch->people[1]))
		goto fail;

	free(usr1);
	free(usr2);
	return ch;

fail:
	free(usr1);
	free(usr2);
	FreeChannelObject(ch); // NULL-safe, frees people[] and the struct
	return NULL;
}
YampChannel* CreateGCChannelObjectFromID(const char* id) {
	const char* sql = "SELECT name,owner,icon FROM gc WHERE id=?";
	sqlite3_stmt* stmt = NULL;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return NULL;
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);

	if (sqlite3_step(stmt) != SQLITE_ROW) {
		sqlite3_finalize(stmt);
		return NULL;
	}

	YampChannel* ch = calloc(1, sizeof *ch);
	if (!ch) {
		sqlite3_finalize(stmt);
		return NULL;
	}
	snprintf(ch->id, sizeof ch->id, "%s", id);
	ch->type = YAMP_GC;
	ch->name = dup0((const char*)sqlite3_column_text(stmt, 0));
	ch->owner = dup0((const char*)sqlite3_column_text(stmt, 1));
	ch->icon = dup0((const char*)sqlite3_column_text(stmt, 2));
	ch->last_msg = GetLastMessageID(id);
	sqlite3_finalize(stmt);

	YampUser** members = NULL;
	int n = ListGCMembersObjectsFromID((char*)id, &members);
	ch->people = members; // NULL when n == 0
	ch->npeople = n;
	return ch;
}

char* CreateSpaceChannel(const char* space_id, const char* name, int type,
						 const char* parent, int pos) {
	if (!space_id || !name || !YAMP_IS_SPACE_TYPE(type))
		return NULL;

	char* id = NULL;
	sqlite3_stmt* stmt = NULL;
	int rc;

	if (sqlite3_exec(DB, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
		return NULL;

	if (parent) {
		if (sqlite3_prepare_v2(DB,
							   "SELECT space, type FROM channels WHERE id = ?",
							   -1, &stmt, NULL) != SQLITE_OK)
			goto fail;
		sqlite3_bind_text(stmt, 1, parent, -1, SQLITE_STATIC);
		int ok =
			sqlite3_step(stmt) == SQLITE_ROW &&
			strcmp((const char*)sqlite3_column_text(stmt, 0), space_id) == 0 &&
			sqlite3_column_int(stmt, 1) == YAMP_SPACE_CATEGORY;
		sqlite3_finalize(stmt);
		stmt = NULL;
		if (!ok)
			goto fail;
	}

	int next = 0;
	if (sqlite3_prepare_v2(DB,
						   "SELECT COALESCE(MAX(pos) + 1, 0) FROM channels "
						   "WHERE space = ?1 AND parent IS ?2",
						   -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, space_id, -1, SQLITE_STATIC);
	if (parent)
		sqlite3_bind_text(stmt, 2, parent, -1, SQLITE_STATIC);
	else
		sqlite3_bind_null(stmt, 2);
	if (sqlite3_step(stmt) == SQLITE_ROW)
		next = sqlite3_column_int(stmt, 0);
	sqlite3_finalize(stmt);
	stmt = NULL;

	if (pos < 0 || pos > next)
		pos = next;

	if (pos < next) {
		if (sqlite3_prepare_v2(
				DB,
				"UPDATE channels SET pos = pos + 1 "
				"WHERE space = ?1 AND parent IS ?2 AND pos >= ?3",
				-1, &stmt, NULL) != SQLITE_OK)
			goto fail;
		sqlite3_bind_text(stmt, 1, space_id, -1, SQLITE_STATIC);
		if (parent)
			sqlite3_bind_text(stmt, 2, parent, -1, SQLITE_STATIC);
		else
			sqlite3_bind_null(stmt, 2);
		sqlite3_bind_int(stmt, 3, pos);
		rc = sqlite3_step(stmt);
		sqlite3_finalize(stmt);
		stmt = NULL;
		if (rc != SQLITE_DONE)
			goto fail;
	}

	if (!RegisterUnifiedChannel_GenRetry(&id, type))
		goto fail;

	if (sqlite3_prepare_v2(
			DB,
			"INSERT INTO channels (id, space, parent, name, type, pos) "
			"VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
			-1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, space_id, -1, SQLITE_STATIC);
	if (parent)
		sqlite3_bind_text(stmt, 3, parent, -1, SQLITE_STATIC);
	else
		sqlite3_bind_null(stmt, 3);
	sqlite3_bind_text(stmt, 4, name, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 5, type);
	sqlite3_bind_int(stmt, 6, pos);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	if (sqlite3_exec(DB, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
		goto fail;
	return id;

fail:
	sqlite3_finalize(stmt);
	sqlite3_exec(DB, "ROLLBACK", NULL, NULL, NULL);
	free(id);
	return NULL;
}
int DeleteSpaceChannel(const char* space_id, const char* channel_id) {
	YampChannel* ch = CreateChannelObjectFromID(channel_id);

	if (!space_id || !channel_id)
		return 0;

	sqlite3_stmt* stmt = NULL;
	char* parent = NULL;
	int type = 0, pos = 0;
	int rc;

	if (sqlite3_exec(DB, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
		return 0;

	if (sqlite3_prepare_v2(DB,
						   "SELECT parent, type, pos FROM channels "
						   "WHERE id = ?1 AND space = ?2",
						   -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, channel_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, space_id, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) != SQLITE_ROW)
		goto fail;
	if (sqlite3_column_type(stmt, 0) != SQLITE_NULL) {
		parent = strdup((const char*)sqlite3_column_text(stmt, 0));
		if (!parent)
			goto fail;
	}
	type = sqlite3_column_int(stmt, 1);
	pos = sqlite3_column_int(stmt, 2);
	sqlite3_finalize(stmt);
	stmt = NULL;

	if (type == YAMP_SPACE_CATEGORY) {
		while (sqlite3_prepare_v2(DB, "SELECT id FROM channels WHERE parent=?",
								  -1, &stmt, NULL) == SQLITE_ROW) {
			char* child_id = sqlite3_column_text(stmt, 0);
			DeleteSpaceChannel(space_id, child_id);
		}
		sqlite3_finalize(stmt);
		stmt = NULL;
	}

	if (sqlite3_prepare_v2(DB,
						   "DELETE FROM channels WHERE id = ?1 AND space = ?2",
						   -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, channel_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, space_id, -1, SQLITE_STATIC);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE || sqlite3_changes(DB) != 1)
		goto fail;

	if (sqlite3_prepare_v2(DB,
						   "UPDATE channels SET pos = pos - 1 "
						   "WHERE space = ?1 AND parent IS ?2 AND pos > ?3",
						   -1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, space_id, -1, SQLITE_STATIC);
	if (parent)
		sqlite3_bind_text(stmt, 2, parent, -1, SQLITE_STATIC);
	else
		sqlite3_bind_null(stmt, 2);
	sqlite3_bind_int(stmt, 3, pos);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	if (!UnregisterUnifiedChannel(channel_id))
		goto fail;

	if (sqlite3_exec(DB, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
		goto fail;
	free(parent);
	YampUser** users;
	int n = ListSpaceMembersObjectsFromID(space_id, &users);
	for (int i = 0; i < n; i++) {
		PushChannelDeleted(users[i]->id, channel_id);
	}
	FreeChannelObject(ch);
	return 1;

fail:
	FreeChannelObject(ch);
	sqlite3_finalize(stmt);
	sqlite3_exec(DB, "ROLLBACK", NULL, NULL, NULL);
	free(parent);
	return 0;
}
YampChannel* CreateSpaceChannelObjectFromID(const char* id) {

	const char* sql =
		"SELECT pos, name, type, parent, space FROM channels WHERE id = ?";
	sqlite3_stmt* stmt = NULL;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return NULL;
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);

	if (sqlite3_step(stmt) != SQLITE_ROW) {
		sqlite3_finalize(stmt);
		return NULL;
	}

	YampChannel* ch = calloc(1, sizeof *ch);
	if (!ch) {
		sqlite3_finalize(stmt);
		return NULL;
	}

	snprintf(ch->id, sizeof ch->id, "%s", id);
	ch->pos = sqlite3_column_int(stmt, 0);
	ch->type = sqlite3_column_int(stmt, 2);
	ch->name = dup0((const char*)sqlite3_column_text(stmt, 1));
	ch->parent =
		dup0((const char*)sqlite3_column_text(stmt, 3)); // NULL if top-level
	ch->space = dup0((const char*)sqlite3_column_text(stmt, 4));
	ch->last_msg = GetLastMessageID(id);
	sqlite3_finalize(stmt);
	stmt = NULL;

	const char* csql =
		"SELECT id FROM channels WHERE parent = ? ORDER BY pos ASC";
	if (sqlite3_prepare_v2(DB, csql, -1, &stmt, NULL) != SQLITE_OK)
		return ch; // no kids
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);

	char** ids = NULL;
	int n = 0, cap = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		const char* cid = (const char*)sqlite3_column_text(stmt, 0);
		if (!cid)
			continue;
		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			char** g = realloc(ids, cap * sizeof *g);
			if (!g)
				break;
			ids = g;
		}
		ids[n] = strdup(cid);
		if (ids[n])
			n++;
	}
	sqlite3_finalize(stmt);

	if (n > 0) {
		ch->children = calloc(n, sizeof *ch->children);
		if (ch->children) {
			for (int i = 0; i < n; i++) {
				YampChannel* child = CreateSpaceChannelObjectFromID(ids[i]);
				if (child)
					ch->children[ch->nchildren++] = child; // keeps pos order
			}
		}
	}
	for (int i = 0; i < n; i++)
		free(ids[i]);
	free(ids);

	return ch;
}

YampChannel* CreateChannelObjectFromID(const char* id) {
	uint64_t type = GetChannelTypeFromID(id);

	switch (type) {
	case YAMP_DM:
		return CreateDMChannelObjectFromID(id);

	case YAMP_GC:
		return CreateGCChannelObjectFromID(id);
	}
	if (YAMP_IS_SPACE_TYPE(type)) {
		return CreateSpaceChannelObjectFromID(id);
	}
	return NULL; // what are the types these days maan, jerks love to give fake
				 // ids
}
void FreeChannelObject(YampChannel* ch) {
	if (!ch) {
		return;
	}
	free(ch->name);
	free(ch->parent);
	free(ch->icon);
	free(ch->space);
	free(ch->owner);
	free(ch->last_msg);
	for (int i = 0; i < ch->npeople; i++) {
		FreeUserObject(ch->people[i]);
	}
	free(ch->people);
	for (int i = 0; i < ch->nchildren; i++) {
		FreeChannelObject(ch->children[i]);
	}
	free(ch->children);
	free(ch);
}
cJSON* CreateChannelJSON(YampChannel* channel) {
	cJSON* chjson = cJSON_CreateObject();
	// cJSON is meant to pass the NULLs as JSON nulls, so these should work for
	// other types etc too expected behavior is to pass a null, not to skip the
	// fields here anyway
	cJSON_AddNullableStringToObject(chjson, "id", channel->id);
	cJSON_AddNullableStringToObject(chjson, "name", channel->name);
	cJSON_AddNumberToObject(chjson, "type", channel->type);
	cJSON_AddNumberToObject(chjson, "position",
							channel->pos); // pos is still sent, though the
										   // servers are expected to pre-sort
	cJSON_AddNullableStringToObject(chjson, "icon", channel->icon);
	cJSON_AddNullableStringToObject(chjson, "parent", channel->parent);
	cJSON_AddNullableStringToObject(chjson, "owner", channel->owner);
	cJSON_AddNullableStringToObject(chjson, "space", channel->space);
	cJSON_AddNullableStringToObject(chjson, "last_message_id",
									channel->last_msg);
	if (channel->nchildren && channel->children) {
		cJSON* children = cJSON_CreateArray();
		for (int i = 0; i < channel->nchildren; i++) {
			cJSON_AddItemToArray(children,
								 CreateChannelJSON(channel->children[i]));
		}
		cJSON_AddItemToObject(chjson, "children", children);
	}
	if (channel->npeople && channel->people) {
		cJSON* people = cJSON_CreateArray();
		for (int i = 0; i < channel->npeople; i++) {
			cJSON_AddItemToArray(people, CreateUserJSON(channel->people[i]));
		}
		cJSON_AddItemToObject(chjson, "members",
							  people); // maybe fix this later
	}
	return chjson;
}

// generic for-all-types version
cJSON* CreateChannelJSONFromID(const char* id) {
	YampChannel* channel = CreateChannelObjectFromID(id);

	if (!channel)
		return NULL;

	cJSON* json = CreateChannelJSON(channel);

	FreeChannelObject(channel);

	return json;
}
// ones here skip the db type lookup
cJSON* CreateSpaceChannelJSONFromID(const char* id) {
	if (!id) {
		return NULL;
	}
	YampChannel* ch = CreateSpaceChannelObjectFromID(id);
	if (!ch) {
		return NULL;
	}
	cJSON* ret = CreateChannelJSON(ch);
	FreeChannelObject(ch);
	return ret;
}

int CreateChannelsListFromID(
	const char* id, char* parent,
	YampChannel*** output) { // Pointer of a YampChannel* heap array
	const char* sql =
		parent
			? "SELECT id FROM channels WHERE space=? AND parent=? ORDER BY pos"
			: "SELECT id FROM channels WHERE space=? AND parent IS NULL ORDER "
			  "BY pos"; // root channels query
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);

	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	if (parent)
		sqlite3_bind_text(stmt, 2, parent, -1, SQLITE_STATIC);
	*output = NULL; // NULL it out for realloc
	int nchannels = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		*output = realloc(*output, sizeof(YampChannel*) * (nchannels + 1));
		(*output)[nchannels] =
			CreateSpaceChannelObjectFromID(sqlite3_column_text(stmt, 0));
		nchannels++;
	}
	sqlite3_finalize(stmt);
	return nchannels > 0;
}
int CreateChannelsListJSONFromID(const char* id, char* parent, cJSON** output) {
	const char* sql =
		parent
			? "SELECT id FROM channels WHERE space=? AND parent=? ORDER BY pos"
			: "SELECT id FROM channels WHERE space=? AND parent IS NULL ORDER "
			  "BY pos"; // root channels query
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);

	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	if (parent)
		sqlite3_bind_text(stmt, 2, parent, -1, SQLITE_STATIC);
	*output = cJSON_CreateArray(); // NULL it out for realloc
	int nchannels = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		cJSON_AddItemToArray(*output, CreateSpaceChannelJSONFromID(
										  sqlite3_column_text(stmt, 0)));
		nchannels++;
	}
	sqlite3_finalize(stmt);
	return nchannels > 0;
}
char* CreateGC(YampUser* creator, int ninitmember, YampUser** initmembers) {
	char* id;
	sqlite3_stmt* stmt = NULL;
	int rc = SQLITE_ERROR;

	if (sqlite3_exec(DB, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
		return NULL;

	if (!RegisterUnifiedChannel_GenRetry(&id, 1)) {
		goto fail;
	}

	// 2. the gc row
	if (sqlite3_prepare_v2(DB, "INSERT INTO gc (id, owner) VALUES (?, ?)", -1,
						   &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, creator->id, -1, SQLITE_STATIC);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	if (sqlite3_prepare_v2(
			DB,
			"INSERT INTO \"user-gc\" (\"user-id\", \"gc-id\") VALUES (?, ?)",
			-1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	for (int i = 0; i <= ninitmember; i++) {
		YampUser* usr = i == 0 ? creator : initmembers[i - 1];
		if (i > 0 && strcmp(usr->id, creator->id) == 0)
			continue;
		sqlite3_reset(stmt);
		sqlite3_clear_bindings(stmt);
		sqlite3_bind_text(stmt, 1, usr->id, -1, SQLITE_STATIC);
		sqlite3_bind_text(stmt, 2, id, -1, SQLITE_STATIC);
		if (sqlite3_step(stmt) != SQLITE_DONE)
			goto fail;
	}
	sqlite3_finalize(stmt);
	stmt = NULL;

	if (sqlite3_exec(DB, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
		goto fail;
	return id;

fail:
	sqlite3_finalize(stmt);
	sqlite3_exec(DB, "ROLLBACK", NULL, NULL, NULL);
	return NULL;
}
int UpdateGC(YampChannel* conv) {
	if (!conv)
		return 0;

	const char* sql =
		"UPDATE \"gc\" SET \"name\" = ?, \"icon\" = ? WHERE \"id\" = ?";
	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_text(stmt, 1, conv->name, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, conv->icon, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, conv->id, -1, SQLITE_STATIC);

	int ok = sqlite3_step(stmt) == SQLITE_DONE;
	sqlite3_finalize(stmt);
	return ok;
}
int IsGCOwner(char* uid, char* gcid) {
	const char* sql = "SELECT \"owner\" FROM \"gc\" WHERE \"id\" = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, gcid, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW &&
		strcmp(uid, sqlite3_column_text(stmt, 0)) == 0) {
		sqlite3_finalize(stmt);
		return 1;
	}
	sqlite3_finalize(stmt);
	return 0;
}
int SetGCOwner(char* gcid, char* uid) {
	const char* sql = "UPDATE \"gc\" SET \"owner\" = ? WHERE \"id\" = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, gcid, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_DONE) {
		sqlite3_finalize(stmt);
		return 1;
	}
	sqlite3_finalize(stmt);
	return 0;
}
int IsInGC(char* uid, char* gcid) {
	const char* sql =
		"SELECT 1 FROM \"user-gc\" WHERE \"user-id\" = ? AND \"gc-id\" = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, gcid, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		sqlite3_finalize(stmt);
		return 1;
	}
	sqlite3_finalize(stmt);
	return 0;
}
cJSON* ListGCMembersJSONFromID(const char* id) {
	const char* sql = "SELECT \"user-id\" FROM \"user-gc\" WHERE \"gc-id\" = ?";
	sqlite3_stmt* stmt;

	cJSON* members = cJSON_CreateArray();
	if (!members)
		return NULL;

	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK) {
		cJSON_Delete(members);
		return NULL;
	}
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);

	while (sqlite3_step(stmt) == SQLITE_ROW) {
		const char* uid = (const char*)sqlite3_column_text(stmt, 0);
		if (!uid)
			continue;

		cJSON* tmp = NULL;
		if (CreateUserJSONFromID(uid, &tmp))
			cJSON_AddItemToArray(members, tmp);
	}

	sqlite3_finalize(stmt);
	return members;
}
int ListGCMembersObjectsFromID(char* id, YampUser*** out) {
	const char* sql = "SELECT \"user-id\" FROM \"user-gc\" WHERE \"gc-id\" = ?";
	sqlite3_stmt* stmt;
	*out = NULL;
	if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);

	YampUser** arr = NULL;
	int n = 0, cap = 0;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		const char* uid = (const char*)sqlite3_column_text(stmt, 0);
		if (!uid)
			continue;
		if (n == cap) {
			cap = cap ? cap * 2 : 8;
			YampUser** g = realloc(arr, cap * sizeof *arr);
			if (!g) {
				FreeUserArray(arr, n);
				sqlite3_finalize(stmt);
				return 0;
			}
			arr = g;
		}
		if (CreateUserObjectFromID(uid, &arr[n]))
			n++;
	}
	sqlite3_finalize(stmt);
	*out = arr;
	return n;
}

void FreeUserArray(YampUser** arr, int n) {
	for (int i = 0; i < n; i++)
		FreeUserObject(arr[i]);
	free(arr);
}

int GetGCMemberCount(char* gcid) {
	const char* sql = "SELECT COUNT(*) FROM \"user-gc\" WHERE \"gc-id\"=?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, gcid, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		int ret = sqlite3_column_int(stmt, 0);
		sqlite3_finalize(stmt);
		return ret;
	}
	sqlite3_finalize(stmt);
	return -1;
}
int AddMemberToGC(char* uid, char* gcid) {
	const char* sql =
		"INSERT INTO \"user-gc\" (\"user-id\", \"gc-id\") VALUES (?, ?)";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, gcid, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_DONE) {
		sqlite3_finalize(stmt);
		return 1;
	}
	sqlite3_finalize(stmt);
	return 0;
}
int RemoveMemberFromGC(const char* uid, const char* gcid) {
	const char* sql =
		"DELETE FROM \"user-gc\" WHERE \"user-id\"=? AND \"gc-id\"=?";
	sqlite3_stmt* stmt = NULL;

	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, uid, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, gcid, -1, SQLITE_STATIC);

	int ok = (sqlite3_step(stmt) == SQLITE_DONE);
	int changed = sqlite3_changes(DB) > 0;
	sqlite3_finalize(stmt);
	if (!changed) {
		return -1; // nothing changed but should not block if()'s
	}
	return ok;
}

cJSON* GetMessageHistoryPage(const char* where, const char* before, int limit) {
	static const char* sql_newest =
		"SELECT \"author\",\"content\",\"id\",\"type\",\"reply\",\"timestamp\" "
		"FROM \"messages\" WHERE \"channel\" = ?1 "
		"ORDER BY \"timestamp\" DESC, rowid DESC LIMIT ?2";

	static const char* sql_before =
		"SELECT \"author\",\"content\",\"id\",\"type\",\"reply\",\"timestamp\" "
		"FROM \"messages\" WHERE \"channel\" = ?1 "
		"AND (\"timestamp\", rowid) < "
		"  (SELECT \"timestamp\", rowid FROM \"messages\" "
		"   WHERE \"id\" = ?3 AND \"channel\" = ?1) "
		"ORDER BY \"timestamp\" DESC, rowid DESC LIMIT ?2";

	sqlite3_stmt* stmt = NULL;
	if (sqlite3_prepare_v2(DB, before ? sql_before : sql_newest, -1, &stmt,
						   NULL) != SQLITE_OK) {
		return NULL;
	}

	sqlite3_bind_text(stmt, 1, where, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 2, limit > 0 ? limit : -1);
	if (before)
		sqlite3_bind_text(stmt, 3, before, -1, SQLITE_STATIC);

	cJSON* list = cJSON_CreateArray();
	if (!list) {
		sqlite3_finalize(stmt);
		return NULL;
	}

	int rc;
	while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
		YampMessage msg = {0};

		const char* author = (const char*)sqlite3_column_text(stmt, 0);
		const char* content = (const char*)sqlite3_column_text(stmt, 1);
		const char* id = (const char*)sqlite3_column_text(stmt, 2);
		const char* reply = (const char*)sqlite3_column_text(stmt, 4);

		CreateUserObjectFromID(author, &msg.author);
		snprintf(msg.id, sizeof(msg.id), "%s", id ? id : "");
		snprintf(msg.channel, sizeof(msg.channel), "%s", where);
		msg.content = dup0(content ? content : "");
		msg.type = sqlite3_column_int(stmt, 3);
		if (reply && *reply)
			msg.reply = CreateMessageTypeFromID(reply);
		msg.timestamp = sqlite3_column_int(stmt, 5);
		msg.nAttachments =
			ListAttachmentObjectsForID((char*)id, &msg.attachments);
		msg.nMentions = ListMentionObjects((char*)id, &msg.mentions);
		cJSON* obj = CreateMessageObject(&msg);
		FreeMessageFields(&msg);
		free(msg.attachments);
		if (!obj) {
			rc = SQLITE_ERROR;
			break;
		}
		cJSON_InsertItemInArray(list, 0, obj);
	}

	sqlite3_finalize(stmt);

	if (rc != SQLITE_DONE) {
		cJSON_Delete(list);
		return NULL;
	}
	return list;
}

cJSON* GetMessageHistory(char* where) {
	return GetMessageHistoryPage(where, NULL, 0);
}
int PushEvent(Connection con, char* event, cJSON* data) {
	cJSON* payload = cJSON_CreateObject();
	cJSON_AddStringToObject(payload, "type", "event");
	cJSON_AddStringToObject(payload, "event", event);
	cJSON_AddItemToObject(payload, "data", data);
	if (con.connected) {
		char* out = cJSON_Print(payload);
		if (con.encrypt) {
			TLSYAMPSend(con.ssl, out, strlen(out));
		} else {
			YAMPSend(con.fd, out, strlen(out));
		}
		free(out);
		return 1;
	}
	return 0;
}
int PushEventToUser(char* toID, char* event, cJSON* data) {
	YampUser search;
	strcpy(search.id, toID);
	const YampUser* usr = FindUserByID(toID);
	if (usr) {
		UserSession* ses = usr->sessions;
		int ret = 1;
		while (ses) {
			ret = ret && PushEvent(ses->con, event, data);
			ses = ses->next;
		}
		return ret;
	}
	cJSON_Delete(data);
	return 0;
}
int PushRecvIM(char* toID, char* channel, YampMessage* msg, int nonce) {
	cJSON* payload = cJSON_CreateObject();
	cJSON* message = CreateMessageObject(msg);
	if (message) {
		cJSON_AddItemToObject(payload, "message", message);
	}
	if (strcmp(toID, msg->author->id) == 0) {
		cJSON_AddNumberToObject(payload, "nonce", nonce);
	}
	PushEventToUser(toID, "recvim", payload);
	return 0;
}

int PushFQ(char* toID, char* fromID) {
	cJSON* payload = cJSON_CreateObject();
	cJSON* user;
	if (!CreateUserJSONFromID(fromID, &user)) {
		return 0;
	}
	cJSON_AddItemToObject(payload, "user", user);
	return PushEventToUser(toID, "IncomingFriendReq", payload);
}

int PushStatusUpdate(char* toWho, char* who, YampStatus* status) {
	cJSON* payload = cJSON_CreateObject();
	cJSON_AddStringToObject(payload, "user", who);
	cJSON_AddItemToObject(payload, "status", CreateStatusJSON(status));
	return PushEventToUser(toWho, "StatusUpdate", payload);
}

int PushNewSpace(char* who, char* space_id) {
	cJSON* body = CreateSpaceJSONFromID(space_id);
	if (!body)
		return 0;
	return PushEventToUser(who, "NewSpace", body);
}
int PushUpdatedRoles(char* space_id) {
	int ok = 1;
	YampUser** members = NULL;
	int nPeople = ListSpaceMembersObjectsFromID(space_id,&members);
	if(!nPeople && !members){
		return 0;
	}

	cJSON* roles = ListRolesJSONFromSpaceID(space_id);
	for(int i = 0; i<nPeople; i++){
		ok &= PushEventToUser(members[i]->id, "RolesUpdated", roles);
	}
	FreeUserArray(members, nPeople);
	return ok;
}

int PushNewChannel(char* user_id, YampChannel* ch) {
	cJSON* channel = CreateChannelJSON(ch);
	cJSON* body = cJSON_CreateObject();
	cJSON_AddItemToObject(body, "channel", channel);
	return PushEventToUser(user_id, "NewChannel", body);
}
int PushChannelUpdated(char* user_id, YampChannel* ch) {
	cJSON* channel = CreateChannelJSON(ch);
	cJSON* body = cJSON_CreateObject();
	cJSON_AddItemToObject(body, "channel", channel);
	return PushEventToUser(user_id, "ChannelUpdated", body);
}
int PushChannelDeleted(char* user_id, char* ch) {
	cJSON* body = cJSON_CreateObject();
	cJSON_AddStringToObject(body, "channel", ch);
	return PushEventToUser(user_id, "ChannelDeleted", body);
}

int PushNewFriend(char* who, char* user_id) {
	cJSON* body = NULL;
	if (!CreateUserJSONFromID(user_id, &body))
		return 0;
	return PushEventToUser(who, "NewFriend", body);
}

int PushMemberLeft(char* userid, char* member_id, char* conv) {
	cJSON* body = cJSON_CreateObject();
	cJSON_AddStringToObject(body, "channel_id", (conv));
	cJSON* usr;
	int ok = CreateUserJSONFromID(member_id, &usr);
	if (!ok) {
		cJSON_Delete(body);
		return 0;
	}
	cJSON_AddItemToObject(body, "member", usr);
	return PushEventToUser(userid, "MemberLeft", body);
}
int PushMemberJoined(char* userid, char* member_id, char* conv) {
	cJSON* body = cJSON_CreateObject();
	cJSON_AddStringToObject(body, "channel_id", (conv));
	cJSON* usr;
	int ok = CreateUserJSONFromID(member_id, &usr);
	if (!ok) {
		cJSON_Delete(body);
		return 0;
	}
	cJSON_AddItemToObject(body, "member", usr);
	return PushEventToUser(userid, "MemberJoined", body);
}
int PushSpaceMemberLeft(char* userid, char* member_id, char* space) {
	cJSON* body = cJSON_CreateObject();
	cJSON_AddStringToObject(body, "space_id", space);
	cJSON* usr;
	int ok = CreateUserJSONFromID(member_id, &usr);
	if (!ok) {
		cJSON_Delete(body);
		return 0;
	}
	cJSON_AddItemToObject(body, "member", usr);
	return PushEventToUser(userid, "SpaceMemberLeft", body);
}
int PushSpaceMemberJoined(char* userid, char* member_id, char* space) {
	cJSON* body = cJSON_CreateObject();
	cJSON_AddStringToObject(body, "space_id", space);
	cJSON* usr;
	int ok = CreateUserJSONFromID(member_id, &usr);
	if (!ok) {
		cJSON_Delete(body);
		return 0;
	}
	cJSON_AddItemToObject(body, "member", usr);
	return PushEventToUser(userid, "SpaceMemberJoined", body);
}

int PushProfileUpdate(char* toID, char* fromID) {
	cJSON* body = NULL;
	if (!CreateUserJSONFromID(fromID, &body))
		return 0;
	return PushEventToUser(toID, "ProfileUpdate", body);
}
int PushSpaceUpdate(char* user, char* space_id) {
	cJSON* body = NULL;
	body = CreateSpaceJSONFromID(space_id);
	if (body) {
		return PushEventToUser(user, "SpaceUpdate", body);
	} else {
		return 0;
	}
}
// Shared by JoinChannel / LeftChannel / Typing, which have identical payloads
static int PushUserChannelEvent(char* toID, char* fromID, char* channel,
								const char* event) {
	cJSON* user = NULL;
	if (!CreateUserJSONFromID(fromID, &user))
		return 0;

	cJSON* body = cJSON_CreateObject();
	cJSON_AddItemToObject(body, "user", user);
	cJSON_AddStringToObject(body, "channel_id", channel);
	return PushEventToUser(toID, event, body);
}

int PushJoinChannel(char* toID, char* fromID, char* channel) {
	return PushUserChannelEvent(toID, fromID, channel, "JoinChannel");
}
int PushLeftChannel(char* toID, char* fromID, char* channel) {
	return PushUserChannelEvent(toID, fromID, channel, "LeftChannel");
}
int PushTyping(char* toID, char* fromID, char* channel) {
	return PushUserChannelEvent(toID, fromID, channel, "Typing");
}

int PushMessageDeleted(char* toID, char* message) {
	cJSON* body = cJSON_CreateObject();
	cJSON_AddStringToObject(body, "message_id", message);
	return PushEventToUser(toID, "MessageDeleted", body);
}




void CreateFriendship(char* sender, char* accepter) {
	sqlite3_stmt* stmt;
	char* query = "INSERT INTO \"friendship\" (sender,accepter) VALUES (?,?)";
	sqlite3_prepare_v2(DB, query, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, sender, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, accepter, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
}
int DestroyFriendReq(char* sender, char* receiver) {
	static const char* query =
		"DELETE FROM \"friendreq\" WHERE sender = ? AND recver = ?";
	sqlite3_stmt* stmt;

	if (sqlite3_prepare_v2(DB, query, -1, &stmt, NULL) != SQLITE_OK)
		return 0;

	sqlite3_bind_text(stmt, 1, sender, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, receiver, -1, SQLITE_STATIC);

	int rc = sqlite3_step(stmt);
	int deleted = (rc == SQLITE_DONE) ? sqlite3_changes(DB) : 0;

	sqlite3_finalize(stmt);
	return deleted > 0;
}
void CreateFriendReq(char* sender, char* receiver) {
	sqlite3_stmt* stmt;
	char* query = "INSERT INTO \"friendreq\" (sender,recver) VALUES (?,?)";
	sqlite3_prepare_v2(DB, query, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, sender, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, receiver, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
}

int ListFriendReqs(const char* user, FriendReqEntry** out) {
	sqlite3_stmt* stmt;
	const char* query = "SELECT sender, recver FROM friendreq WHERE sender = "
						"? OR recver = ?";
	if (sqlite3_prepare_v2(DB, query, -1, &stmt, NULL) != SQLITE_OK)
		return -1;
	sqlite3_bind_text(stmt, 1, user, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, user, -1, SQLITE_STATIC);

	int count = 0, cap = 0;
	*out = NULL;
	while (sqlite3_step(stmt) == SQLITE_ROW) {
		const char* s = (const char*)sqlite3_column_text(stmt, 0);
		const char* r = (const char*)sqlite3_column_text(stmt, 1);
		if (count == cap) {
			cap = cap ? cap * 2 : 16;
			FriendReqEntry* g = realloc(*out, cap * sizeof(**out));
			if (!g) {
				sqlite3_finalize(stmt);
				return -1;
			}
			*out = g;
		}
		int outgoing = strcmp(s, user) == 0;
		(*out)[count].id = strdup(outgoing ? r : s);
		(*out)[count].outgoing = outgoing;
		count++;
	}
	sqlite3_finalize(stmt);
	return count;
}