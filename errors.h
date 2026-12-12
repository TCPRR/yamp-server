
typedef struct {
	int code;
	const char* msg;
} ErrorData;
static const ErrorData errors[] = {
	{0, "OK"},
	{1, "Not authenticated"},
	{2, "Forbidden"},
	{3, "Malformed request"},
	{4, "Internal server error"},
	{5, "Ratelimited"},
	{6, "Invalid credentials"},
	{7, "Not allowed as this user"},
	{8, "Already friends"},
	{9, "You cannot friend yourself (That's schizophrenia)"},
	{10, "No such object"},
	{11, "No such channel, malformed channel field?"},
	{12, "Above the maximum length of a text field"},
	{13, "Replied message does not exist"},
	{14, "Already in this space"},
	{15, "The group chat is full!"},
	{16, "Malformed envelope"},
	{17, "Cannot leave the group as the owner"},
	{18,"No such endpoint and/or missing endpoint"},
	{19,"Invite code has expired"},
	{20,"Object already exists (overlapping names etc maybe)"},
};

#define YAMP_OK                  0
#define YAMP_NOT_AUTHENTICATED   1
#define YAMP_FORBIDDEN           2
#define YAMP_MALFORMED_REQUEST   3
#define YAMP_INTERNAL_ERROR      4
#define YAMP_RATELIMITED         5
#define YAMP_INVALID_CREDENTIALS 6
#define YAMP_NOT_OWNED_BY_USER 7
#define YAMP_ALREADY_FRIENDS     8
#define YAMP_CANNOT_FRIEND_SELF  9
#define YAMP_NO_SUCH_OBJECT      10
#define YAMP_NO_SUCH_CHANNEL     11
#define YAMP_FIELD_TOO_LONG      12
#define YAMP_NO_SUCH_REPLY       13
#define YAMP_ALREADY_IN_SPACE    14
#define YAMP_GROUP_FULL          15
#define YAMP_MALFORMED_ENVELOPE  16
#define YAMP_OWNER_CANNOT_LEAVE  17
#define YAMP_NO_SUCH_ENDPOINT    18
#define YAMP_EXPIRED_INVITE    19
#define YAMP_OBJECT_ALREADY_EXISTS    20