#include "helpers.h"
#include "hmap/hashmap.h"
#include "types.h"
#include <openssl/sha.h>
#include <stdio.h>
#include <sqlite3.h>
#include <cjson/cJSON.h>
#include "globals.h"
#include "handlers.h"

// fuck glib embrace this shit
void FreeStrList(char** arr, int cnt){
	for(int i = 0; i<cnt; i++){
		free(arr[i]);
	}
	free(arr);
}

cJSON* cJSON_AddNullableStringToObject(cJSON* obj, char* key, char* str){
	if(str){
		return cJSON_AddStringToObject(obj, key, str);
	} else {
		return cJSON_AddNullToObject(obj, key);
	}
}

#define UP(x) (*(YampUser* const*)(x))
#define SP(x) (*(UserSession* const*)(x))

void hmap_username_free(void* item) {}
void hmap_userid_free(void* item) {}
void hmap_session_free(void* item) {}

uint64_t hmap_username_hash(const void* item, uint64_t s0, uint64_t s1) {
	return hashmap_sip(UP(item)->username, strlen(UP(item)->username), s0, s1);
}
int hmap_username_compare(const void* a, const void* b, void* ud) {
	return strcmp(UP(a)->username, UP(b)->username);
}
uint64_t hmap_userid_hash(const void* item, uint64_t s0, uint64_t s1) {
	return hashmap_sip(UP(item)->id, strlen(UP(item)->id), s0, s1);
}
int hmap_userid_compare(const void* a, const void* b, void* ud) {
	return strcmp(UP(a)->id, UP(b)->id);
}
uint64_t hmap_session_hash(const void* item, uint64_t s0, uint64_t s1) {
	return hashmap_sip(&SP(item)->con.fd, sizeof SP(item)->con.fd, s0, s1);
}
int hmap_session_compare(const void* a, const void* b, void* ud) {
	return SP(a)->con.fd != SP(b)->con.fd;
}

UserSession* FindSessionByFD(int fd) {
	UserSession key = {0};
	key.con.fd = fd;
	UserSession* kp = &key;
	UserSession** r = hashmap_get(UserSessionsByFD, &kp);
	return r ? *r : NULL;
}
UserSession* FindSessionByConnection(Connection* con) {
	UserSession key = {0};
	key.con = *con;
	UserSession* kp = &key;
	UserSession** r = hashmap_get(UserSessionsByFD, &kp);
	return r ? *r : NULL;
}
YampUser* FindUserByID(const char* id) {
	YampUser key = {0};
	strncpy(key.id, id, sizeof key.id - 1);
	YampUser* kp = &key;
	YampUser** r = hashmap_get(UsersByID, &kp);
	return r ? *r : NULL;
}

char* MakeDMChannel(const char* a, const char* b) {
	char* ret = malloc(strlen(a)+strlen(b)+2);
	if (strcmp(a, b) < 0) {
		sprintf(ret,"%s|%s", a, b);
		return ret;
	} else {
		sprintf(ret,"%s|%s", b, a);
		return ret;
	}
}

void sha256_hex(const char* input, char* output_hex) {
	unsigned char hash[SHA256_DIGEST_LENGTH];
	SHA256((unsigned char*)input, strlen(input), hash);

	// convert to hex string
	for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
		sprintf(output_hex + (i * 2), "%02x", hash[i]);
	}
	output_hex[SHA256_DIGEST_LENGTH * 2] = '\0';
}



char* dup0(const char* s) { return s ? strdup(s) : NULL; }


static int IDInList(char** list, int n, const char* id) {
	for (int i = 0; i < n; i++)
		if (strcmp(list[i], id) == 0)
			return 1;
	return 0;
}

static void AddUniqueID(char*** list, int* n, const char* id) {
	if (!id || IDInList(*list, *n, id))
		return;
	char** tmp = realloc(*list, (*n + 1) * sizeof(char*));
	if (!tmp)
		return;
	*list = tmp;
	(*list)[*n] = strdup(id);
	(*n)++;
}

void FreeIDList(char** list, int n) {
	for (int i = 0; i < n; i++)
		free(list[i]);
	free(list);
}

char** CollectRelatedUserIDs(const char* selfid, int includeSelf, int* count) {
	char** list = NULL;
	*count = 0;
	if (includeSelf && selfid) {
		AddUniqueID(&list, count, selfid);
	}

	cJSON* spaces = CreateSpacesListJSONFromID(selfid);
	for (int i = 0; i < cJSON_GetArraySize(spaces); i++) {
		cJSON* idj = cJSON_GetObjectItem(cJSON_GetArrayItem(spaces, i), "id");
		if (!cJSON_IsString(idj))
			continue;
		cJSON* members = ListSpaceMembersJSONFromID(idj->valuestring);
		for (int j = 0; j < cJSON_GetArraySize(members); j++) {
			cJSON* mid =
				cJSON_GetObjectItem(cJSON_GetArrayItem(members, j), "id");
			if (cJSON_IsString(mid))
				AddUniqueID(&list, count, mid->valuestring);
		}
		cJSON_Delete(members);
	}
	cJSON_Delete(spaces);

	cJSON* friends = CreateFriendsListJSONFromUserID(selfid);
	for (int i = 0; i < cJSON_GetArraySize(friends); i++) {
		cJSON* fid = cJSON_GetObjectItem(cJSON_GetArrayItem(friends, i), "id");
		if (cJSON_IsString(fid))
			AddUniqueID(&list, count, fid->valuestring);
	}
	cJSON_Delete(friends);
	return list;
}

static void AddMemberIDsFromJSON(char*** list, int* n, cJSON* members) {
	for (int i = 0; i < cJSON_GetArraySize(members); i++) {
		cJSON* mid = cJSON_GetObjectItem(cJSON_GetArrayItem(members, i), "id");
		if (cJSON_IsString(mid))
			AddUniqueID(list, n, mid->valuestring);
	}
}

char** CollectChannelMemberIDs(const char* channel, int chtype,
									  int* count) {
	char** list = NULL;
	*count = 0;
	if (YAMP_IS_SPACE_TYPE(chtype)) {
		char* space_id = GetSpaceFromChannelID(channel);
		if (!space_id)
			return NULL;
		YampUser** users;
		int n = ListSpaceMembersObjectsFromID(space_id,&users);
		for(int i = 0; i<n; i++){
			AddUniqueID(&list, count, users[i]->id);
		}
		free(space_id);
		FreeUserArray(users, n);
	} else if (chtype == YAMP_GC) {
		YampUser** users;
		int n = ListGCMembersObjectsFromID(channel,&users);
		for(int i = 0; i<n; i++){
			AddUniqueID(&list, count, users[i]->id);
		}
		FreeUserArray(users, n);
	} else if (chtype == YAMP_DM) {
		YampChannel* ch = CreateChannelObjectFromID(channel);
		if (ch) {
			AddUniqueID(&list, count, ch->people[0]->id);
			AddUniqueID(&list, count, ch->people[1]->id);
			FreeChannelObject(ch);
		}
	}
	return list;
}



FieldState ReadNullableString(const cJSON* obj, const char* key,
									 const char** out) {
	*out = NULL;
	cJSON* item = cJSON_GetObjectItem(obj, key);
	if (!item)
		return F_ABSENT;
	if (cJSON_IsNull(item))
		return F_NULL;
	if (cJSON_IsString(item) && item->valuestring) {
		*out = item->valuestring;
		return F_SET;
	}
	return F_BAD;
}
FieldState ReadNullableInt(const cJSON* obj, const char* key, int* out) {
	cJSON* item = cJSON_GetObjectItem(obj, key);
	if (!item)
		return F_ABSENT;
	if (cJSON_IsNull(item))
		return F_NULL;
	if (cJSON_IsNumber(item)) {
		*out = item->valueint;
		return F_SET;
	}
	return F_BAD;
}