/* Copyright (c) 2026, Nova Labs */
/* Copyright (c) 2026, CyB0rgg */
/* See LICENSE for licensing information. */

#include "../coa.h"
#include "../debug.h"
#include "../list.h"
#include "../radmsg.h"
#include "../radmsgcrypto.h"
#include "../radsecproxy.h"
#include "../reverse_coa.h"
#include "../udp.h"
#include "../util.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

extern void removequeue(struct gqueue *q); /* not in a header */

int numtests = 0;

static uint8_t *secret = (uint8_t *)"testing123";
static int secretlen = 10;
static char *literalrealm[] = {"Example.COM", NULL};
static char *regexprealm[] = {"/\\.example\\.net$/", NULL};

/* the last packet sent to the originating server */
static uint8_t *sentbuf;
static int sentlen, sentcount;

void test_ok(int condition, char *msg) {
    if (!condition)
        printf("not ");
    printf("ok %d - %s\n", ++numtests, msg);
}

void test_eq(int expected, int actual, char *msg) {
    if (actual != expected)
        printf("not ");
    printf("ok %d - %s (expected %d, got %d)\n", ++numtests, msg, expected, actual);
}

static int stubradput(struct server *server, unsigned char *buf, int len) {
    free(sentbuf);
    sentbuf = malloc(len);
    memcpy(sentbuf, buf, len);
    sentlen = len;
    sentcount++;
    return 1;
}

static struct protodefs stubpdef = {.clientradput = stubradput};

/* a CoA-ACK with its response authenticator over rqauth, with a Proxy-State attribute when asked */
static int coaack(uint8_t *pkt, uint8_t id, int withattr, const uint8_t *rqauth) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int len = withattr ? 26 : 20;

    memset(pkt, 0, 26);
    pkt[0] = RAD_CoA_ACK;
    pkt[1] = id;
    pkt[3] = len;
    if (withattr) {
        pkt[20] = RAD_Attr_Proxy_State;
        pkt[21] = 6;
        memcpy(pkt + 22, "\xde\xad\xbe\xef", 4);
    }
    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);
    EVP_DigestUpdate(ctx, pkt, 4);
    EVP_DigestUpdate(ctx, rqauth, 16);
    EVP_DigestUpdate(ctx, pkt + 20, len - 20);
    EVP_DigestUpdate(ctx, secret, secretlen);
    EVP_DigestFinal_ex(ctx, pkt + 4, NULL);
    EVP_MD_CTX_free(ctx);
    return len;
}

/* a client block with one entry, registered for reverse coa; a sibling when asked */
static struct client *newclientfull(uint8_t type, char *name, char *nasid, char **realms, char *addr, int sibling) {
    struct clsrvconf *conf = calloc(1, sizeof(struct clsrvconf));
    struct client *client = calloc(1, sizeof(struct client));
    struct sockaddr_in sin = {.sin_family = AF_INET};

    conf->name = name;
    conf->type = type;
    conf->secret = secret;
    conf->secret_len = secretlen;
    conf->nas_identifier = nasid;
    conf->reverse_coa_realms = realms;
    conf->reverse_coa_sibling = sibling;
    reverse_coa_compile_realms(conf);
    reverse_coa_compile_nas_identifier(conf);
    conf->coaport = 3799;
    conf->reverse_coa_timeout = 30;
    conf->lock = malloc(sizeof(pthread_mutex_t));
    pthread_mutex_init(conf->lock, NULL);
    conf->clients = list_create();
    list_push(conf->clients, client);
    inet_pton(AF_INET, addr, &sin.sin_addr);
    client->conf = conf;
    client->addr = addr_copy((struct sockaddr *)&sin);
    client->identity = strdup(name);
    pthread_mutex_init(&client->lock, NULL);
    pthread_mutex_init(&client->reverse_coa_lock, NULL);
    client->replyq = newqueue();
    client->reverse_coa_route = reverse_coa_route_new(client);
    register_reverse_coa_client(client);
    return client;
}

static struct client *newclienttype(uint8_t type, char *name, char *nasid, char **realms, char *addr) {
    return newclientfull(type, name, nasid, realms, addr, 0);
}

static struct client *newclient(char *name, char *nasid, char **realms, char *addr) {
    return newclienttype(RAD_UDP, name, nasid, realms, addr);
}

/* a tls client that is another proxy of this site */
static struct client *newsibling(char *name, char *addr) {
    return newclientfull(RAD_TLS, name, NULL, NULL, addr, 1);
}

static void freeclient(struct client *client) {
    unregister_reverse_coa_client(client);
    free_reverse_coa_rqs(client);
    free_reverse_coa_identifiers(client);
    reverse_coa_route_deref(client->reverse_coa_route);
    removequeue(client->replyq);
    pthread_mutex_destroy(&client->lock);
    pthread_mutex_destroy(&client->reverse_coa_lock);
    free(client->addr);
    free(client->identity);
    list_free(client->conf->clients);
    reverse_coa_free_realms(client->conf);
    reverse_coa_free_nas_identifier(client->conf);
    pthread_mutex_destroy(client->conf->lock);
    free(client->conf->lock);
    free(client->conf);
    free(client);
}

/* a server with acceptReverseCoA, answered through stubradput */
static struct server *newserver(char *name) {
    struct server *server = calloc(1, sizeof(struct server));

    server->conf = calloc(1, sizeof(struct clsrvconf));
    server->conf->name = name;
    server->conf->type = RAD_TLS;
    server->conf->secret = secret;
    server->conf->secret_len = secretlen;
    server->conf->pdef = &stubpdef;
    server->conf->accept_reverse_coa = 1;
    server->reverse_coa_seen = calloc(MAX_REQUESTS, sizeof(struct coa_dedup_slot));
    pthread_mutex_init(&server->reverse_coa_lock, NULL);
    return server;
}

static void freeserver(struct server *server) {
    drain_coa_dedup(server);
    free(server->reverse_coa_seen);
    pthread_mutex_destroy(&server->reverse_coa_lock);
    free(server->conf);
    free(server);
}

/* a request with Operator-Name and NAS-Identifier when given */
static struct radmsg *request(uint8_t code, uint8_t id, char *opname, char *nasid) {
    struct radmsg *msg = radmsg_init(code, id, NULL);

    if (opname)
        radmsg_add(msg, maketlv(RAD_Attr_Operator_Name, strlen(opname), opname), 0);
    if (nasid)
        radmsg_add(msg, maketlv(RAD_Attr_NAS_Identifier, strlen(nasid), nasid), 0);
    return msg;
}

/* a request with Operator-Name, NAS-Identifier, an Operator-NAS-Identifier of onilen
   octets and a NAS-IP-Address, each when given */
static struct radmsg *carried(uint8_t code, uint8_t id, char *opname, char *nasid, const void *oni, uint8_t onilen, const char *ip4) {
    struct radmsg *msg = radmsg_init(code, id, NULL);
    struct in_addr a;

    if (opname)
        radmsg_add(msg, maketlv(RAD_Attr_Operator_Name, strlen(opname), opname), 0);
    if (nasid)
        radmsg_add(msg, maketlv(RAD_Attr_NAS_Identifier, strlen(nasid), nasid), 0);
    if (oni)
        radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, onilen, (void *)oni), 0);
    if (ip4 && inet_pton(AF_INET, ip4, &a) == 1)
        radmsg_add(msg, maketlv(RAD_Attr_NAS_IP_Address, 4, &a), 0);
    return msg;
}

/* the connection forwards an Access-Request with these */
static void carry(struct client *c, char *opname, char *nasid, const char *oni, const char *ip4) {
    struct radmsg *msg = carried(RAD_Access_Request, 1, opname, nasid, oni, oni ? strlen(oni) : 0, ip4);

    learn_reverse_coa_identifiers(c, msg);
    radmsg_free(msg);
}

static int remembered(struct client *c) {
    return _internal_reverse_coa_identifier_count(c);
}

static time_t seen_of(struct client *c, const char *realm, uint8_t kind, const char *value) {
    return _internal_reverse_coa_identifier_seen(c, realm, kind, value, strlen(value));
}

static time_t seen_ip4(struct client *c, const char *realm, const char *ip4) {
    struct in_addr a;

    inet_pton(AF_INET, ip4, &a);
    return _internal_reverse_coa_identifier_seen(c, realm, REVERSE_COA_ID_NASIP4, &a, 4);
}

/* the client the request was sent to answers it, so nothing stays in flight */
static void answered(struct request *rq) {
    struct radmsg *ack;

    if (!rq)
        return;
    if (rq->from) {
        ack = radmsg_init(rq->replybuf[0] == RAD_Disconnect_Request ? RAD_Disconnect_ACK : RAD_CoA_ACK, rq->newid, NULL);
        forward_coa_response(rq->from, ack);
        radmsg_free(ack);
    }
    freerq(rq);
}

/* routes msg from server and frees it */
static int dispatch(struct server *server, struct radmsg *msg) {
    int result = _internal_dispatch_reverse_coa(server, NULL, msg);

    radmsg_free(msg);
    return result;
}

/* the packet queued for a client, decoded: sendreply() frees the message once encoded */
static struct radmsg *sentmsg(struct request *rq) {
    return rq && rq->replybuf ? buf2radmsg(rq->replybuf, rq->replybuflen, secret, secretlen, NULL) : NULL;
}

/* the request queued for the client, NULL if none */
static struct request *queued(struct client *client) {
    return (struct request *)list_shift(client->replyq->entries);
}

int main(int argc, char *argv[]) {
    uint8_t rqauth[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    struct client *nas, *proxy;
    struct server *server;

    debug_init("t_reverse_coa");
    init_reverse_coa();

    /* response authenticator */
    {
        uint8_t pkt[26], other[16];
        int len = coaack(pkt, 7, 0, rqauth);

        test_ok(radmsg_validate_response_auth(pkt, len, secret, secretlen, rqauth), "correct authenticator");
        memcpy(other, rqauth, 16);
        other[0] ^= 0xff;
        test_ok(!radmsg_validate_response_auth(pkt, len, secret, secretlen, other), "wrong request authenticator");
        test_ok(!radmsg_validate_response_auth(pkt, 19, secret, secretlen, rqauth), "short");
        memset(pkt + 20, 0xff, 6);
        test_ok(radmsg_validate_response_auth(pkt, 20, secret, secretlen, rqauth), "declared length used");
        test_ok(!radmsg_validate_response_auth(pkt, 26, secret, secretlen, rqauth), "trailing bytes fail");
        len = coaack(pkt, 8, 1, rqauth);
        test_ok(radmsg_validate_response_auth(pkt, len, secret, secretlen, rqauth), "with attribute");
    }

    /* pending response lookup */
    {
        struct client *client = newclient("udp", NULL, NULL, "192.0.2.100");
        struct sockaddr_in from = {.sin_family = AF_INET, .sin_port = htons(3799)};
        struct request dummy; /* not a real request, never freed */
        uint8_t pkt[26];
        int len = coaack(pkt, 7, 0, rqauth);

        inet_pton(AF_INET, "192.0.2.100", &from.sin_addr);
        memset(&dummy, 0, sizeof(dummy));
        client->sock = 42;
        client->reverse_coa_rqs = calloc(MAX_REQUESTS, sizeof(struct rqout));
        client->reverse_coa_rqs[7].rq = &dummy;
        memcpy(client->reverse_coa_rqs[7].sentauth, rqauth, 16); /* sentauth as send_coa_to_client stores it */
        test_ok(findreversecoaclient(client->conf, 42, (struct sockaddr *)&from, pkt, len) == client, "response matched");
        test_ok(!findreversecoaclient(client->conf, 99, (struct sockaddr *)&from, pkt, len), "wrong socket");
        from.sin_addr.s_addr ^= 1;
        test_ok(!findreversecoaclient(client->conf, 42, (struct sockaddr *)&from, pkt, len), "wrong source");
        from.sin_addr.s_addr ^= 1;
        client->reverse_coa_rqs[7].sentauth[0] ^= 0xff;
        test_ok(!findreversecoaclient(client->conf, 42, (struct sockaddr *)&from, pkt, len), "other request authenticator");
        client->reverse_coa_rqs[7].sentauth[0] ^= 0xff;
        pkt[1] = 8;
        test_ok(!findreversecoaclient(client->conf, 42, (struct sockaddr *)&from, pkt, len), "nothing pending for the id");
        client->reverse_coa_rqs[7].rq = NULL;
        freeclient(client);
    }

    /* token */
    {
        char token[REVERSE_COA_TOKEN_LEN + 1], token2[REVERSE_COA_TOKEN_LEN + 1], parsed[REVERSE_COA_TOKEN_LEN + 1];
        struct tlv *attr;

        test_ok(reverse_coa_newtoken(token) && strlen(token) == REVERSE_COA_TOKEN_LEN, "token length");
        test_ok(reverse_coa_newtoken(token2) && strcmp(token, token2) != 0, "tokens differ");
        attr = makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, token);
        test_ok(attr && attr->l == REVERSE_COA_TOKEN_LEN + 1 && attr->v[0] == 8, "token as attribute 241.8");
        test_ok(reverse_coa_token(attr, parsed) && !strcmp(parsed, token), "token parses");
        freetlv(attr);
        attr = makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, 9, (void *)"nas-1.lab");
        test_ok(!reverse_coa_token(attr, parsed), "foreign identifier rejected");
        freetlv(attr);
        test_ok(!reverse_coa_token(NULL, parsed), "missing attribute rejected");

        /* ReverseCoATokenKey: the token follows the identity */
        reverse_coa_settokenkey("sixteen-char-key");
        test_ok(reverse_coa_peertoken(token, "CN=nas-1,O=lab", NULL) && strlen(token) == REVERSE_COA_TOKEN_LEN, "keyed token length");
        test_ok(reverse_coa_peertoken(token2, "CN=nas-1,O=lab", NULL) && !strcmp(token, token2), "keyed token is the same for the same identity");
        test_ok(reverse_coa_peertoken(token2, "CN=nas-2,O=lab", NULL) && strcmp(token, token2) != 0, "keyed token differs per identity");
        {
            struct sockaddr_in a = {.sin_family = AF_INET}, b = {.sin_family = AF_INET};
            char token3[REVERSE_COA_TOKEN_LEN + 1];

            inet_pton(AF_INET, "198.51.100.1", &a.sin_addr);
            inet_pton(AF_INET, "198.51.100.2", &b.sin_addr);
            test_ok(reverse_coa_peertoken(token2, "CN=nas-1,O=lab", (struct sockaddr *)&a) && strcmp(token, token2) != 0, "the peer address is part of the keyed token");
            test_ok(reverse_coa_peertoken(token3, "CN=nas-1,O=lab", (struct sockaddr *)&a) && !strcmp(token2, token3), "same identity and address, same token");
            test_ok(reverse_coa_peertoken(token3, "CN=nas-1,O=lab", (struct sockaddr *)&b) && strcmp(token2, token3) != 0, "one certificate from two addresses, two tokens");
        }
        /* the token of a nas that has sent a request: its identity and what it says it is */
        {
            struct radmsg *rq1 = request(RAD_Access_Request, 1, NULL, "ap-1"), *rq2 = request(RAD_Access_Request, 2, NULL, "ap-2");
            struct radmsg *noid = request(RAD_Access_Request, 3, NULL, NULL), *bare = request(RAD_Access_Request, 4, NULL, NULL);
            struct sockaddr_in a = {.sin_family = AF_INET}, b = {.sin_family = AF_INET};
            uint8_t lan[4] = {10, 0, 0, 1};
            char token3[REVERSE_COA_TOKEN_LEN + 1];

            inet_pton(AF_INET, "198.51.100.1", &a.sin_addr);
            inet_pton(AF_INET, "198.51.100.2", &b.sin_addr);
            radmsg_add(noid, maketlv(RAD_Attr_NAS_IP_Address, 4, lan), 0);
            test_ok(reverse_coa_nastoken(token, "CN=fleet,O=lab", rq1, (struct sockaddr *)&a) && strlen(token) == REVERSE_COA_TOKEN_LEN, "nas token length");
            test_ok(reverse_coa_nastoken(token2, "CN=fleet,O=lab", rq1, (struct sockaddr *)&b) && !strcmp(token, token2), "same nas from another address, same token");
            test_ok(reverse_coa_nastoken(token2, "CN=fleet,O=lab", rq1, NULL) && !strcmp(token, token2), "the address is not part of it");
            test_ok(reverse_coa_nastoken(token2, "CN=fleet,O=lab", rq2, (struct sockaddr *)&a) && strcmp(token, token2) != 0, "another nas on the certificate, another token");
            test_ok(reverse_coa_nastoken(token2, "CN=other,O=lab", rq1, (struct sockaddr *)&a) && strcmp(token, token2) != 0, "same nas-identifier on another certificate, another token");
            test_ok(reverse_coa_nastoken(token2, "CN=fleet,O=lab", noid, (struct sockaddr *)&a) && strcmp(token, token2) != 0, "no nas-identifier: the nas address instead");
            test_ok(reverse_coa_nastoken(token3, "CN=fleet,O=lab", noid, (struct sockaddr *)&b) && !strcmp(token2, token3), "the nas address from another peer address, same token");
            test_ok(reverse_coa_nastoken(token2, "CN=fleet,O=lab", bare, (struct sockaddr *)&a) && reverse_coa_peertoken(token3, "CN=fleet,O=lab", (struct sockaddr *)&a) && !strcmp(token2, token3), "neither: the peer address, as before the first request");
            radmsg_free(rq1);
            radmsg_free(rq2);
            radmsg_free(noid);
            radmsg_free(bare);
        }
        reverse_coa_settokenkey("another-key-of-16");
        test_ok(reverse_coa_peertoken(token2, "CN=nas-1,O=lab", NULL) && strcmp(token, token2) != 0, "keyed token differs per key");
        test_ok(reverse_coa_peertoken(token2, NULL, NULL) && strlen(token2) == REVERSE_COA_TOKEN_LEN, "no identity gives a random token");
        reverse_coa_settokenkey(NULL);
        test_ok(reverse_coa_peertoken(token2, "CN=nas-1,O=lab", NULL) && strcmp(token, token2) != 0, "without a key the token is random");

        /* without a key a connection keeps the random value it got, so a request carrying
           it finds the connection after any number of requests from the nas */
        {
            struct client *nokey = newclienttype(RAD_TLS, "nokey", NULL, NULL, "192.0.2.77");
            struct radmsg *acct = request(RAD_Accounting_Request, 1, NULL, "nokey-1");
            char before[REVERSE_COA_TOKEN_LEN + 1];

            reverse_coa_peertoken(nokey->token, nokey->identity, nokey->addr);
            strcpy(before, nokey->token);
            learn_nas_identity(nokey, acct);
            learn_nas_identity(nokey, acct);
            test_ok(!strcmp(nokey->token, before), "no key: the value does not change with requests");
            radmsg_free(acct);
            freeclient(nokey);
        }

        /* a udp nas is named by the address it is reached at: the value from its request
           is the value from a CoA that carries only the address */
        {
            struct client *udpnas = newclienttype(RAD_UDP, "udpblock", NULL, NULL, "192.0.2.100");
            struct radmsg *acct = request(RAD_Accounting_Request, 1, NULL, "udp-nas");
            struct radmsg *coa = request(RAD_CoA_Request, 2, "1example.com", NULL);
            uint8_t v4[4] = {192, 0, 2, 100};
            char fromcoa[REVERSE_COA_TOKEN_LEN + 1];

            reverse_coa_settokenkey("sixteen-char-key");
            radmsg_add(acct, maketlv(RAD_Attr_NAS_IP_Address, 4, v4), 0);
            radmsg_add(coa, maketlv(RAD_Attr_NAS_IP_Address, 4, v4), 0);
            learn_nas_identity(udpnas, acct);
            test_ok(reverse_coa_udptoken(fromcoa, "udpblock", coa, NULL) && !strcmp(fromcoa, udpnas->token), "udp: the value follows the address, not the nas-identifier");
            test_ok(reverse_coa_nastoken(fromcoa, "udpblock", acct, NULL) && strcmp(fromcoa, udpnas->token) != 0, "and differs from the nas-identifier's");
            radmsg_free(acct);
            radmsg_free(coa);
            freeclient(udpnas);
            reverse_coa_settokenkey(NULL);
        }
    }

    /* operator attributes */
    {
        struct radmsg *msg = request(RAD_CoA_Request, 1, "1example.com", NULL);
        uint32_t code = 0;

        radmsg_add(msg, maketlv(RAD_Attr_User_Name, 8, (void *)"user@abc"), 0);
        radmsg_add(msg, makeexttlv(RAD_ExtAttr_Original_Packet_Code, 4, &code), 0);
        radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, 5, (void *)"nas-1"), 0);
        strip_operator_attrs(msg);
        test_ok(!radmsg_gettype(msg, RAD_Attr_Operator_Name), "operator-name stripped");
        test_ok(!radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier), "operator-nas-identifier stripped");
        test_ok(radmsg_getexttype(msg, RAD_ExtAttr_Original_Packet_Code) && radmsg_gettype(msg, RAD_Attr_User_Name), "other attributes kept");
        radmsg_free(msg);
    }

    /* operator-nas-identifier */
    {
        struct client *client = newclient("edge", NULL, NULL, "192.0.2.1");
        struct radmsg *msg = request(RAD_Access_Request, 1, NULL, NULL);
        struct tlv *attr;
        struct list *ext;
        char parsed[REVERSE_COA_TOKEN_LEN + 1];

        strcpy(client->token, "0123456789abcdef");
        test_ok(add_operator_nas_identifier(client, msg) && !radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier), "nothing added without operator-name");
        radmsg_add(msg, maketlv(RAD_Attr_Operator_Name, 12, (void *)"4EXAMPLE:XX"), 0);
        attr = add_operator_nas_identifier(client, msg) ? radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier) : NULL;
        test_ok(attr && reverse_coa_token(attr, parsed) && !strcmp(parsed, client->token), "added next to operator-name");
        add_operator_nas_identifier(client, msg);
        ext = radmsg_getalltype(msg, RAD_ExtAttr_Operator_NAS_Identifier.t);
        test_eq(1, ext ? (int)list_count(ext) : 0, "no second operator-nas-identifier");
        list_free(ext);
        radmsg_free(msg);
        freeclient(client);
    }

    /* nas address */
    {
        struct radmsg *msg = request(RAD_Disconnect_Request, 1, NULL, NULL);
        struct sockaddr_storage ss;
        uint8_t v4[4] = {10, 0, 0, 69};
        uint8_t v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

        test_ok(!reverse_coa_nas_addr(msg, &ss), "no address attribute");
        radmsg_add(msg, maketlv(RAD_Attr_NAS_IPv6_Address, 16, v6), 0);
        test_ok(reverse_coa_nas_addr(msg, &ss) && ss.ss_family == AF_INET6 && !memcmp(&((struct sockaddr_in6 *)&ss)->sin6_addr, v6, 16), "nas-ipv6-address");
        radmsg_add(msg, maketlv(RAD_Attr_NAS_IP_Address, 4, v4), 0);
        test_ok(reverse_coa_nas_addr(msg, &ss) && ss.ss_family == AF_INET && !memcmp(&((struct sockaddr_in *)&ss)->sin_addr, v4, 4) && !((struct sockaddr_in *)&ss)->sin_port, "nas-ip-address preferred");
        radmsg_free(msg);
    }

    /* nas identity */
    {
        struct client *client = newclient("mapped", "nas-m", NULL, "192.0.2.102");
        struct sockaddr_in6 sin6 = {.sin6_family = AF_INET6};
        struct radmsg *msg = request(RAD_CoA_Request, 1, NULL, NULL);
        uint8_t v4[4] = {192, 0, 2, 102};

        inet_pton(AF_INET6, "::ffff:192.0.2.102", &sin6.sin6_addr);
        free(client->addr);
        client->addr = addr_copy((struct sockaddr *)&sin6);
        test_ok(!_internal_match_nas_identifier(client, msg), "not named");
        radmsg_add(msg, maketlv(RAD_Attr_NAS_IP_Address, 4, v4), 0);
        test_ok(_internal_match_nas_identifier(client, msg), "nas-ip-address on a v4-mapped client");
        radmsg_free(msg);
        msg = request(RAD_CoA_Request, 1, NULL, "nas-x");
        radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, 5, (void *)"nas-m"), 0);
        test_ok(_internal_match_nas_identifier(client, msg), "operator-nas-identifier");
        radmsg_free(msg);
        freeclient(client);
    }

    /* realm values of a block, compiled once */
    {
        struct clsrvconf conf;
        char *good[] = {"Example.COM", "/\\.example\\.net$/", NULL}, *bad[] = {"/[unclosed/", NULL};

        memset(&conf, 0, sizeof(conf));
        conf.reverse_coa_realms = good;
        test_ok(reverse_coa_compile_realms(&conf) && conf.reverse_coa_regexes, "realm values compiled");
        reverse_coa_free_realms(&conf);
        test_ok(!conf.reverse_coa_regexes, "compiled realm values freed");
        conf.reverse_coa_realms = bad;
        test_ok(!reverse_coa_compile_realms(&conf) && !conf.reverse_coa_regexes, "invalid regexp rejected");
    }

    /* relayed message-authenticator */
    {
        struct radmsg *nak = radmsg_init(RAD_Disconnect_NAK, 5, rqauth), *back;
        uint8_t stale[16], *buf = NULL;
        int len;

        memset(stale, 0x5a, 16);
        radmsg_add(nak, maketlvlongint(RAD_Attr_Error_Cause, RAD_Err_Unsupported_Extension), 0);
        radmsg_add(nak, maketlv(RAD_Attr_Message_Authenticator, 16, stale), 0);
        len = radmsg2buf(nak, secret, secretlen, &buf);
        back = buf2radmsg(buf, len, secret, secretlen, rqauth);
        test_ok(back && (back->authstate == RSP_RADMSG_INVALID || back->authstate == RSP_RADMSG_MSGAUTH_INVALID), "stale msgauth fails");
        radmsg_free(back);
        free(buf);
        memcpy(nak->auth, rqauth, 16);
        ensuremsgauthfront(nak);
        len = radmsg2buf(nak, secret, secretlen, &buf);
        back = buf2radmsg(buf, len, secret, secretlen, rqauth);
        test_ok(back && back->authstate == RSP_RADMSG_MSGAUTH_VALID, "fresh msgauth verifies");
        radmsg_free(back);
        free(buf);
        radmsg_free(nak);
    }

    /* pending */
    {
        struct client *client = newclient("idle", NULL, NULL, "192.0.2.101");

        test_ok(!client_has_pending_reverse_coa(client), "nothing sent");
        client->reverse_coa_rqs = calloc(MAX_REQUESTS, sizeof(struct rqout));
        test_ok(!client_has_pending_reverse_coa(client), "nothing pending");
        client->reverse_coa_rqs[200].rq = newrequest();
        client->reverse_coa_rqs[200].expiry.tv_sec = time(NULL) + 30;
        client->reverse_coa_pending = 1;
        test_ok(client_has_pending_reverse_coa(client), "pending set");
        client->reverse_coa_rqs[200].expiry.tv_sec = time(NULL) - 30;
        test_ok(client_has_pending_reverse_coa(client), "an overdue request still counts until the sweep");
        reverse_coa_expire_client(client);
        test_ok(!client_has_pending_reverse_coa(client) && !client->reverse_coa_rqs[200].rq, "expired slot cleared by the sweep");
        freeclient(client);
    }

    /* a client's request the dup cache let go of while a reverse coa still holds it as
       origin: kept on the client until teardown clears its client pointer */
    {
        struct client *c = newclient("gone", NULL, NULL, "192.0.2.199");
        struct request *rq = newrequest(), *held;

        rq->from = c;
        rq->rqid = 7;
        c->rqs[7] = newrqref(rq);
        held = newrqref(rq); /* the reverse coa's origin reference */
        freerq(rq);          /* the creator's */
        removeclientrq(c, 7); /* the dup cache purge */
        test_ok(!c->rqs[7] && held->from == c && c->reverse_coa_origins && list_first(c->reverse_coa_origins), "purged but kept while a reverse coa holds it");
        removeclientrqs(c); /* teardown */
        test_ok(held->from == NULL && !c->reverse_coa_origins, "teardown cleared the client pointer");
        freerq(held);
        freeclient(c);
    }

    /* tunnel-password obfuscated under the server's secret is readable at the nas under its own */
    {
        struct server *s2 = newserver("hub2");
        struct client *n2 = newclient("nas2", "nas-7", literalrealm, "192.0.2.77");
        struct request *rq;
        struct radmsg *msg, *back;
        struct tlv *attr;
        uint8_t zero16[16] = {0}, plain[16], value[3 + 16];

        s2->conf->secret = (uint8_t *)"server-secret";
        s2->conf->secret_len = 13;
        memset(plain, 0, sizeof(plain));
        plain[0] = 8;
        memcpy(plain + 1, "password", 8);
        value[0] = 0;
        value[1] = 0x80;
        value[2] = 0x01;
        memcpy(value + 3, plain, sizeof(plain));
        pwdcrypt(1, value + 3, sizeof(plain), s2->conf->secret, s2->conf->secret_len, zero16, value + 1, 2);
        msg = request(RAD_CoA_Request, 93, "1example.com", "nas-7");
        radmsg_add(msg, maketlv(RAD_Attr_Tunnel_Password, sizeof(value), value), 0);
        test_eq(0, dispatch(s2, msg), "coa with a tunnel-password sent to the nas");
        rq = queued(n2);
        back = sentmsg(rq);
        attr = back ? radmsg_gettype(back, RAD_Attr_Tunnel_Password) : NULL;
        test_ok(attr && attr->l == sizeof(value) &&
                    pwdcrypt(0, attr->v + 3, sizeof(plain), secret, secretlen, zero16, attr->v + 1, 2) &&
                    !memcmp(attr->v + 3, plain, sizeof(plain)),
                "tunnel-password readable at the nas under the nas's secret");
        radmsg_free(back);
        freerq(rq);

        /* a retry for a client that has gone is not sent at all */
        rq = newrequest();
        rq->from = NULL;
        msg = request(RAD_CoA_Request, 94, "1example.com", "nas-7");
        test_eq(RAD_Err_Request_Not_Routable, _internal_dispatch_reverse_coa(NULL, rq, msg), "client gone: not routed");
        test_ok(!queued(n2), "nothing sent to the nas for it");
        radmsg_free(msg);
        freerq(rq);
        freeclient(n2);
        freeserver(s2);
    }

    server = newserver("hub");
    nas = newclient("nas", "nas-1", literalrealm, "192.0.2.10");
    proxy = newclient("proxy", NULL, NULL, "192.0.2.20");

    /* realm registry */
    {
        struct client *other = newclient("other", "nas-2", regexprealm, "192.0.2.30");
        struct request *rq;

        test_eq(0, dispatch(server, request(RAD_CoA_Request, 1, "1example.com", "nas-1")), "literal realm");
        rq = queued(nas);
        test_ok(rq != NULL, "case-insensitive match delivered");
        freerq(rq);
        test_eq(0, dispatch(server, request(RAD_CoA_Request, 2, "1ap.example.net", "nas-2")), "regexp realm");
        rq = queued(other);
        test_ok(rq != NULL, "regexp match delivered");
        freerq(rq);
        test_eq(RAD_Err_NAS_Identification_Mismatch, dispatch(server, request(RAD_CoA_Request, 3, "1example.com", "nas-2")), "nas not named 403");
        test_eq(RAD_Err_Missing_Attribute, dispatch(server, request(RAD_CoA_Request, 6, "1example.com", NULL)), "no nas identification at all 402");
        test_eq(RAD_Err_Request_Not_Routable, dispatch(server, request(RAD_CoA_Request, 4, "1example.org", "nas-1")), "unknown realm 502");
        test_ok(!queued(nas) && !queued(other), "nothing queued");
        unregister_reverse_coa_client(other);
        test_ok(!_internal_reverse_coa_route_target(other->reverse_coa_route), "unregister clears the target");
        test_eq(RAD_Err_Request_Not_Routable, dispatch(server, request(RAD_CoA_Request, 5, "1ap.example.net", "nas-2")), "unregistered realm 502");
        freeclient(other);
    }

    /* literal realm values before regexps */
    {
        static char *catchall[] = {"/\\.biz$/", NULL}, *named[] = {"example.biz", NULL};
        struct client *wide = newclienttype(RAD_TLS, "wide", NULL, catchall, "192.0.2.51");
        struct client *exact = newclienttype(RAD_TLS, "exact", NULL, named, "192.0.2.52");
        struct request *rq;

        test_eq(0, dispatch(server, request(RAD_CoA_Request, 40, "1example.biz", NULL)), "literal and regexp realm");
        rq = queued(exact);
        test_ok(rq && !queued(wide), "literal value before a regexp registered first");
        freerq(rq);
        freeclient(exact);
        freeclient(wide);
    }

    /* dispatch */
    {
        struct request *rq, *origin;
        struct radmsg *msg, *sent;
        uint8_t v4[4] = {192, 0, 2, 10};

        test_eq(0, dispatch(server, request(RAD_CoA_Request, 10, "1example.com", "nas-1")), "named nas");
        rq = queued(nas);
        sent = rq ? buf2radmsg(rq->replybuf, rq->replybuflen, secret, secretlen, NULL) : NULL;
        test_ok(sent && sent->authstate == RSP_RADMSG_MSGAUTH_VALID, "signed for the client");
        test_ok(sent && !radmsg_gettype(sent, RAD_Attr_Operator_Name) && !radmsg_getexttype(sent, RAD_ExtAttr_Operator_NAS_Identifier), "operator attributes removed");
        test_ok(sent && radmsg_gettype(sent, RAD_Attr_NAS_Identifier), "nas-identifier kept");
        test_ok(rq && rq->rqid == 10 && rq->to == server && sent && sent->id == rq->newid, "answers to the server");
        test_ok(rq && rq->to_override && ntohs(((struct sockaddr_in *)rq->to_override)->sin_port) == 3799, "sent to the coa port");
        radmsg_free(sent);
        freerq(rq);

        /* a plain rfc 5176 request names the nas by address */
        msg = request(RAD_CoA_Request, 11, NULL, NULL);
        radmsg_add(msg, maketlv(RAD_Attr_NAS_IP_Address, 4, v4), 0);
        test_eq(0, dispatch(server, msg), "nas-ip-address without operator-name");
        rq = queued(nas);
        test_ok(rq != NULL, "delivered by address");
        freerq(rq);

        /* operator-nas-identifier names the connection, next to operator-name only */
        strcpy(nas->token, "0123456789abcdef");
        msg = request(RAD_CoA_Request, 12, "1example.org", NULL);
        radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, nas->token), 0);
        test_eq(0, dispatch(server, msg), "token names the connection");
        rq = queued(nas);
        test_ok(rq != NULL, "delivered by token");
        freerq(rq);
        msg = request(RAD_CoA_Request, 13, NULL, NULL);
        radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, nas->token), 0);
        test_eq(RAD_Err_Request_Not_Routable, dispatch(server, msg), "token without operator-name ignored");

        /* a keyed token follows the identity, so a fleet on one certificate shares it:
           the nas the request names gets the request, whichever connected first */
        {
            struct client *twin = newclient("nas-twin", "nas-2", literalrealm, "192.0.2.12");

            strcpy(twin->token, nas->token);
            msg = request(RAD_CoA_Request, 14, "1example.org", "nas-2");
            radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, nas->token), 0);
            test_eq(0, dispatch(server, msg), "shared token, second nas named");
            rq = queued(twin);
            test_ok(rq != NULL, "delivered to the nas named");
            freerq(rq);
            test_ok(queued(nas) == NULL, "not to the first connection with the token");
            msg = request(RAD_CoA_Request, 15, "1example.org", "nas-1");
            radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, nas->token), 0);
            test_eq(0, dispatch(server, msg), "shared token, first nas named");
            rq = queued(nas);
            test_ok(rq != NULL, "delivered to the first nas");
            freerq(rq);
            test_ok(queued(twin) == NULL, "not to the second");

            /* none named: the connection that sent a request most recently, so a nas that
               reconnected is reached while its old connection lingers */
            twin->last_request = time(NULL);
            nas->last_request = twin->last_request - 60;
            msg = request(RAD_CoA_Request, 16, "1example.org", NULL);
            radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, nas->token), 0);
            test_eq(0, dispatch(server, msg), "shared token, none named");
            rq = queued(twin);
            test_ok(rq != NULL, "delivered to the connection that spoke last");
            freerq(rq);
            test_ok(queued(nas) == NULL, "not to the older one");
            nas->last_request = twin->last_request + 60;
            msg = request(RAD_CoA_Request, 17, "1example.org", NULL);
            radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, nas->token), 0);
            test_eq(0, dispatch(server, msg), "shared token, the other one spoke last");
            rq = queued(nas);
            test_ok(rq != NULL, "delivered to the newer connection");
            freerq(rq);
            test_ok(queued(twin) == NULL, "not to the older one");
            nas->last_request = 0;
            freeclient(twin);
        }

        /* NASidentifier /regexp/: a fleet on one certificate, each connection told apart
           by the NAS-Identifier it sent; nothing learned yet matches nothing */
        {
            struct client *site_a = newclienttype(RAD_TLS, "fleet", "/^site-/", literalrealm, "198.51.100.1");
            struct client *site_b = newclienttype(RAD_TLS, "fleet", "/^site-/", literalrealm, "198.51.100.2");
            struct radmsg *acct;
            uint8_t lan[4] = {192, 168, 1, 1};
            char before[REVERSE_COA_TOKEN_LEN + 1];

            reverse_coa_settokenkey("sixteen-char-key");
            strcpy(site_a->token, "fedcba9876543210");
            strcpy(site_b->token, "fedcba9876543210");
            strcpy(before, site_a->token);
            msg = request(RAD_CoA_Request, 16, "1example.com", "site-b");
            test_eq(RAD_Err_NAS_Identification_Mismatch, dispatch(server, msg), "fleet block, nothing learned yet, nas not found");

            acct = request(RAD_Accounting_Request, 1, NULL, "site-a");
            radmsg_add(acct, maketlv(RAD_Attr_NAS_IP_Address, 4, lan), 0);
            learn_nas_identity(site_a, acct);
            radmsg_free(acct);
            acct = request(RAD_Accounting_Request, 2, NULL, "site-b");
            radmsg_add(acct, maketlv(RAD_Attr_NAS_IP_Address, 4, lan), 0);
            learn_nas_identity(site_b, acct);
            radmsg_free(acct);
            test_ok(strcmp(site_a->token, before) != 0 && strcmp(site_a->token, site_b->token) != 0, "a request sets the token from the nas-identifier, one per nas");
            test_ok(site_a->last_request > 0, "a request stamps the connection");
            test_ok(_internal_match_nas_identifier(site_b, msg = request(RAD_CoA_Request, 0, NULL, "site-b")), "learned nas-identifier matches");
            test_ok(!_internal_match_nas_identifier(site_a, msg), "and not the other site, same lan address");
            radmsg_free(msg);

            msg = request(RAD_CoA_Request, 17, "1example.com", "site-b");
            test_eq(0, dispatch(server, msg), "fleet block, nas named by learned nas-identifier");
            rq = queued(site_b);
            test_ok(rq != NULL, "delivered to site-b");
            freerq(rq);
            test_ok(queued(site_a) == NULL, "not to site-a");

            msg = request(RAD_CoA_Request, 18, "1example.com", "site-a");
            radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, site_a->token), 0);
            test_eq(0, dispatch(server, msg), "fleet block, token names site-a");
            rq = queued(site_a);
            test_ok(rq != NULL, "delivered to site-a by token");
            freerq(rq);
            test_ok(queued(site_b) == NULL, "not to site-b");

            /* site-a reconnects from another address: a new connection, the same nas, the same
               token after its first request; the old connection has not been reaped */
            {
                struct client *site_a2 = newclienttype(RAD_TLS, "fleet", "/^site-/", literalrealm, "203.0.113.9");

                acct = request(RAD_Accounting_Request, 3, NULL, "site-a");
                radmsg_add(acct, maketlv(RAD_Attr_NAS_IP_Address, 4, lan), 0);
                learn_nas_identity(site_a2, acct);
                radmsg_free(acct);
                test_ok(!strcmp(site_a2->token, site_a->token), "same nas from a new address, same token");
                site_a->last_request = site_a2->last_request - 60;
                msg = request(RAD_CoA_Request, 21, "1example.com", NULL);
                radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, site_a->token), 0);
                test_eq(0, dispatch(server, msg), "token on two connections, none named");
                rq = queued(site_a2);
                test_ok(rq != NULL, "delivered on the connection that spoke last");
                {
                    struct radmsg *wire = sentmsg(rq);
                    struct tlv *ni = wire ? radmsg_gettype(wire, RAD_Attr_NAS_Identifier) : NULL;

                    test_ok(ni && ni->l == 6 && !memcmp(ni->v, "site-a", 6), "named by the nas-identifier it sent, not the regexp");
                    radmsg_free(wire);
                }
                freerq(rq);
                test_ok(queued(site_a) == NULL, "not on the lingering one");

                /* site-a names itself by address only in accounting: a second value, kept
                   next to the first; the value added follows the request, and a request
                   carrying either reaches the connection */
                {
                    char byaddr[REVERSE_COA_TOKEN_LEN + 1];

                    acct = request(RAD_Accounting_Request, 4, NULL, NULL);
                    radmsg_add(acct, maketlv(RAD_Attr_NAS_IP_Address, 4, lan), 0);
                    learn_nas_identity(site_a2, acct);
                    test_ok(reverse_coa_nastoken(byaddr, site_a2->identity, acct, site_a2->addr) && !strcmp(site_a2->token, byaddr) && strcmp(byaddr, site_a->token) != 0,
                            "named by address only: the value added is the address's");
                    radmsg_free(acct);
                    site_a->last_request = site_b->last_request = 1;
                    site_a2->last_request = time(NULL) + 5;
                    msg = request(RAD_CoA_Request, 22, "1example.com", NULL);
                    radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, site_a->token), 0);
                    test_eq(0, dispatch(server, msg), "the nas-identifier's value still names the connection");
                    rq = queued(site_a2);
                    test_ok(rq != NULL, "delivered by the earlier value");
                    freerq(rq);
                    msg = request(RAD_CoA_Request, 23, "1example.com", NULL);
                    radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, byaddr), 0);
                    test_eq(0, dispatch(server, msg), "the address's value names it too");
                    rq = queued(site_a2);
                    test_ok(rq != NULL, "delivered by the later value");
                    freerq(rq);
                }
                freeclient(site_a2);
            }

            msg = request(RAD_CoA_Request, 19, "1example.com", "site-c");
            test_eq(RAD_Err_NAS_Identification_Mismatch, dispatch(server, msg), "fleet block, unknown nas is 403");
            msg = request(RAD_CoA_Request, 20, "1example.com", "other-b");
            test_eq(RAD_Err_NAS_Identification_Mismatch, dispatch(server, msg), "fleet block, name outside the regexp is 403");

            reverse_coa_settokenkey(NULL);
            freeclient(site_a);
            freeclient(site_b);
        }

        /* a sibling proxy of the site: a request for a nas not held here is handed to it,
           once, with the operator attributes kept; one that came from a sibling is not */
        {
            struct client *sib = newsibling("edge2", "192.0.2.61");
            struct server *fromsib = newserver("edge2-in");
            struct radmsg *fwd;

            fromsib->conf->reverse_coa_sibling = 1;
            msg = request(RAD_CoA_Request, 30, "1example.com", "nas-9");
            radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, "00000000deadbeef"), 0);
            test_eq(0, dispatch(server, msg), "nas not here, handed to the sibling");
            rq = queued(sib);
            fwd = rq ? buf2radmsg(rq->replybuf, rq->replybuflen, secret, secretlen, NULL) : NULL;
            test_ok(fwd && radmsg_gettype(fwd, RAD_Attr_Operator_Name) && radmsg_getexttype(fwd, RAD_ExtAttr_Operator_NAS_Identifier), "operator attributes kept for the sibling");
            test_ok(rq && rq->to == server, "the answer goes to the server");
            radmsg_free(fwd);
            freerq(rq);
            test_ok(!queued(nas), "not to the local nas");

            msg = request(RAD_CoA_Request, 31, "1example.com", "nas-9");
            test_eq(RAD_Err_NAS_Identification_Mismatch, dispatch(fromsib, msg), "from a sibling, nas not here: 403, not handed on");
            test_ok(!queued(sib) && !queued(nas), "nothing queued");

            msg = request(RAD_CoA_Request, 32, "1example.com", "nas-1");
            test_eq(0, dispatch(server, msg), "nas held here");
            rq = queued(nas);
            test_ok(rq && !queued(sib), "delivered here, not to the sibling");
            freerq(rq);

            msg = request(RAD_CoA_Request, 33, "1example.org", "nas-9");
            test_eq(0, dispatch(server, msg), "realm not served here, handed to the sibling");
            rq = queued(sib);
            test_ok(rq != NULL, "handed by realm");
            freerq(rq);
            msg = request(RAD_CoA_Request, 34, "1example.org", "nas-9");
            test_eq(RAD_Err_Request_Not_Routable, dispatch(fromsib, msg), "from a sibling, realm not served: 502");

            msg = request(RAD_CoA_Request, 35, "1example.com", NULL);
            test_eq(RAD_Err_Missing_Attribute, dispatch(fromsib, msg), "from a sibling, nothing names a nas: 402");

            freeserver(fromsib);
            freeclient(sib);
        }

        /* a nak that says "not here" moves the request to the next candidate with a fresh
           request: 502 from a proxy of the realm, 403 or 502 from a sibling; anything else
           is relayed, and a hub never retries a 403 */
        {
            struct client *p1 = newclienttype(RAD_TLS, "p1", NULL, literalrealm, "192.0.2.71");
            struct client *p2 = newclienttype(RAD_TLS, "p2", NULL, literalrealm, "192.0.2.72");
            struct client *s1 = newsibling("s1", "192.0.2.81");
            struct client *s2 = newsibling("s2", "192.0.2.82");
            struct radmsg *nak, *back;
            struct request *rq2;
            uint8_t *buf, auth[16];
            int len;

            /* the request through the server path, so the duplicate slot records the route */
            msg = request(RAD_CoA_Request, 40, "1example.com", "nas-9");
            memcpy(auth, msg->auth, 16);
            len = radmsg2buf(msg, secret, secretlen, &buf);
            sentcount = 0;
            test_ok(try_handle_reverse_coa_request(server, buf, len) && !sentcount, "sent to the first proxy of the realm");
            rq = queued(p1);
            test_ok(rq && !queued(p2), "the first proxy has it");
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, make_error_cause_tlv(RAD_Err_Request_Not_Routable), 0);
            test_ok(forward_coa_response(p1, nak) && !sentcount, "502 from the first proxy is not relayed");
            rq2 = queued(p2);
            test_ok(rq2 && rq2->rqid == 40 && rq2->to == server && rq2 != rq, "the second proxy gets a fresh request for the same one");
            test_ok(_internal_reverse_coa_route_target(server->reverse_coa_seen[40].route) == p2, "retransmissions follow it");
            radmsg_free(nak);
            nak = radmsg_init(RAD_CoA_ACK, rq2 ? rq2->newid : 0, NULL);
            test_ok(forward_coa_response(p2, nak) && sentcount == 1, "the ack from the second proxy is relayed");
            back = buf2radmsg(sentbuf, sentlen, secret, secretlen, auth);
            test_ok(back && back->code == RAD_CoA_ACK && back->id == 40, "under the original id");
            radmsg_free(back);
            radmsg_free(nak);
            freerq(rq);
            freerq(rq2);
            radmsg_free(msg);

            /* 403 from a proxy of the realm is the site's answer, relayed */
            msg = request(RAD_CoA_Request, 41, "1example.com", "nas-9");
            test_eq(0, dispatch(server, msg), "sent again");
            rq = queued(p1);
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, make_error_cause_tlv(RAD_Err_NAS_Identification_Mismatch), 0);
            sentcount = 0;
            test_ok(forward_coa_response(p1, nak) && sentcount == 1 && !queued(p2), "403 from a proxy relayed, not retried");
            radmsg_free(nak);
            freerq(rq);

            /* with ReverseCoARetryOn403 the hub walks the realm on 403 too; the last 403 is
               relayed */
            reverse_coa_setretry403(1);
            msg = request(RAD_CoA_Request, 46, "1example.com", "nas-9");
            test_eq(0, dispatch(server, msg), "sent again");
            rq = queued(p1);
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, make_error_cause_tlv(RAD_Err_NAS_Identification_Mismatch), 0);
            sentcount = 0;
            test_ok(forward_coa_response(p1, nak) && !sentcount, "retry on 403: the first 403 is not relayed");
            rq2 = queued(p2);
            test_ok(rq2 && rq2->rqid == 46 && rq2->to == server && rq2 != rq, "the second proxy of the realm gets a fresh request for the same one");
            nak->id = rq2 ? rq2->newid : 0;
            test_ok(forward_coa_response(p2, nak) && sentcount == 1, "the last 403 is relayed");
            radmsg_free(nak);
            freerq(rq);
            freerq(rq2);
            reverse_coa_setretry403(0);

            /* 503 is an answer about the session, relayed */
            msg = request(RAD_CoA_Request, 42, "1example.com", "nas-9");
            test_eq(0, dispatch(server, msg), "sent again");
            rq = queued(p1);
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, make_error_cause_tlv(503), 0);
            sentcount = 0;
            test_ok(forward_coa_response(p1, nak) && sentcount == 1 && !queued(p2), "503 relayed, not retried");
            radmsg_free(nak);
            freerq(rq);

            /* every candidate says 502: the last nak is relayed */
            msg = request(RAD_CoA_Request, 43, "1example.com", "nas-9");
            test_eq(0, dispatch(server, msg), "sent again");
            rq = queued(p1);
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, make_error_cause_tlv(RAD_Err_Request_Not_Routable), 0);
            sentcount = 0;
            test_ok(forward_coa_response(p1, nak) && !sentcount, "first 502 not relayed");
            freerq(rq);
            rq = queued(p2);
            nak->id = rq ? rq->newid : 0;
            test_ok(forward_coa_response(p2, nak) && sentcount == 1, "last 502 relayed");
            radmsg_free(nak);
            freerq(rq);

            /* at the edge: a realm not served here goes to the first sibling; its 403
               means not there, the second sibling gets it */
            msg = request(RAD_CoA_Request, 44, "1example.org", "nas-9");
            test_eq(0, dispatch(server, msg), "handed to the first sibling");
            rq = queued(s1);
            test_ok(rq && !queued(s2), "the first sibling has it");
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, make_error_cause_tlv(RAD_Err_NAS_Identification_Mismatch), 0);
            sentcount = 0;
            test_ok(forward_coa_response(s1, nak) && !sentcount, "403 from the first sibling not relayed");
            rq2 = queued(s2);
            test_ok(rq2 && rq2->rqid == 44, "the second sibling gets it");
            radmsg_free(nak);
            nak = radmsg_init(RAD_CoA_ACK, rq2 ? rq2->newid : 0, NULL);
            test_ok(forward_coa_response(s2, nak) && sentcount == 1, "the second sibling's ack relayed");
            radmsg_free(nak);
            freerq(rq);
            freerq(rq2);

            /* no answer from the first proxy: at expiry the next candidate gets a fresh
               request; no answer from the last: 502 to the server, cached for its
               retransmissions */
            msg = request(RAD_CoA_Request, 47, "1example.com", "nas-9");
            memcpy(auth, msg->auth, 16);
            len = radmsg2buf(msg, secret, secretlen, &buf);
            sentcount = 0;
            test_ok(try_handle_reverse_coa_request(server, buf, len) && !sentcount, "sent to the first proxy");
            rq = queued(p1);
            test_ok(rq != NULL, "the first proxy has it");
            p1->reverse_coa_rqs[rq ? rq->newid : 0].expiry.tv_sec = time(NULL) - 1;
            reverse_coa_expire_client(p1);
            rq2 = queued(p2);
            test_ok(rq2 && rq2->rqid == 47 && rq2->to == server && !sentcount, "at expiry the second proxy gets a fresh request, nothing relayed");
            test_ok(_internal_reverse_coa_route_target(server->reverse_coa_seen[47].route) == p2, "retransmissions follow it");
            p2->reverse_coa_rqs[rq2 ? rq2->newid : 0].expiry.tv_sec = time(NULL) - 1;
            reverse_coa_expire_client(p2);
            test_ok(sentcount == 1, "no candidate left: answered");
            back = buf2radmsg(sentbuf, sentlen, secret, secretlen, auth);
            test_ok(back && back->code == RAD_CoA_NAK && back->id == 47, "with a nak under the original id");
            {
                struct tlv *ec = back ? radmsg_gettype(back, RAD_Attr_Error_Cause) : NULL;
                test_ok(ec && ec->l == 4 && tlv2longint(ec) == RAD_Err_Request_Not_Routable, "error-cause 502");
            }
            radmsg_free(back);
            test_ok(server->reverse_coa_seen[47].replybuf != NULL, "the nak is cached for a retransmission");
            freerq(rq);
            freerq(rq2);
            radmsg_free(msg);

            /* the proxy holding the request goes away: the next candidate gets it at
               once, not after the timeout; the last one going: 502 to the server */
            msg = request(RAD_CoA_Request, 48, "1example.com", "nas-9");
            memcpy(auth, msg->auth, 16);
            len = radmsg2buf(msg, secret, secretlen, &buf);
            sentcount = 0;
            test_ok(try_handle_reverse_coa_request(server, buf, len) && !sentcount, "sent to the first proxy");
            rq = queued(p1);
            test_ok(rq != NULL && p1->reverse_coa_pending == 1, "the first proxy has it");
            reverse_coa_abandon_client(p1);
            test_ok(!p1->reverse_coa_pending && !p1->reverse_coa_rqs[rq ? rq->newid : 0].rq, "torn down: nothing left in flight to it");
            rq2 = queued(p2);
            test_ok(rq2 && rq2->rqid == 48 && rq2->to == server && !sentcount, "the second proxy gets it at once, nothing relayed");
            test_ok(_internal_reverse_coa_route_target(server->reverse_coa_seen[48].route) == p2, "retransmissions follow it");
            reverse_coa_abandon_client(p2);
            test_ok(sentcount == 1 && !p2->reverse_coa_pending, "the last one torn down: answered");
            back = buf2radmsg(sentbuf, sentlen, secret, secretlen, auth);
            test_ok(back && back->code == RAD_CoA_NAK && back->id == 48, "with a nak under the original id");
            {
                struct tlv *ec = back ? radmsg_gettype(back, RAD_Attr_Error_Cause) : NULL;
                test_ok(ec && ec->l == 4 && tlv2longint(ec) == RAD_Err_Request_Not_Routable, "error-cause 502");
            }
            radmsg_free(back);
            test_ok(server->reverse_coa_seen[48].replybuf != NULL, "the nak is cached for a retransmission");
            freerq(rq);
            freerq(rq2);
            radmsg_free(msg);
            reverse_coa_abandon_client(p1);
            test_ok(!p1->reverse_coa_pending, "nothing in flight: nothing to abandon");

            /* a udp nas gets a request in flight again every 5 seconds until it answers
               or the request expires; a tls proxy gets it once */
            {
                struct client *unas = newclient("unas", "nas-7", literalrealm, "192.0.2.77");
                struct request *r1, *r2;
                int id;

                sentcount = 0;
                test_eq(0, dispatch(server, request(RAD_CoA_Request, 90, "1example.com", "nas-7")), "sent to the udp nas");
                r1 = queued(unas);
                id = r1 ? r1->newid : 0;
                test_ok(r1 && unas->reverse_coa_rqs[id].tries == 1 && !queued(unas), "one try so far");
                reverse_coa_expire_client(unas);
                test_ok(!queued(unas) && unas->reverse_coa_rqs[id].tries == 1, "not sent again within 5 s");
                unas->reverse_coa_rqs[id].expiry.tv_sec -= 6;
                reverse_coa_expire_client(unas);
                r2 = queued(unas);
                test_ok(r2 == r1 && unas->reverse_coa_rqs[id].tries == 2 && !queued(unas), "sent again after 5 s, the same packet, once");
                if (r2)
                    freerq(r2);
                reverse_coa_expire_client(unas);
                test_ok(!queued(unas) && unas->reverse_coa_rqs[id].tries == 2, "not again before another 5 s");
                unas->reverse_coa_rqs[id].expiry.tv_sec -= 5;
                reverse_coa_expire_client(unas);
                r2 = queued(unas);
                test_ok(r2 == r1 && unas->reverse_coa_rqs[id].tries == 3 && !sentcount, "third try after 10 s, nothing answered yet");
                if (r2)
                    freerq(r2);
                /* expired: the nas is one candidate of its realm, the proxies of the realm
                   follow it; silent too, the server gets a 502 */
                unas->reverse_coa_rqs[id].expiry.tv_sec = time(NULL) - 1;
                reverse_coa_expire_client(unas);
                r2 = queued(p1);
                test_ok(!queued(unas) && !unas->reverse_coa_pending && !sentcount && r2 && r2->rqid == 90, "expired: not sent again, the proxy of the realm gets a fresh request");
                if (r2)
                    p1->reverse_coa_rqs[r2->newid].expiry.tv_sec = time(NULL) - 1;
                reverse_coa_expire_client(p1);
                {
                    struct request *r3 = queued(p2);

                    if (r3)
                        p2->reverse_coa_rqs[r3->newid].expiry.tv_sec = time(NULL) - 1;
                    reverse_coa_expire_client(p2);
                    test_ok(r3 && !queued(p2) && sentcount == 1, "the proxies silent too: 502 to the server");
                    if (r3)
                        freerq(r3);
                }
                back = buf2radmsg(sentbuf, sentlen, secret, secretlen, NULL);
                test_ok(back && back->code == RAD_CoA_NAK && back->id == 90, "nak under the original id");
                radmsg_free(back);
                if (r2)
                    freerq(r2);
                freerq(r1);
                freeclient(unas);

                msg = request(RAD_CoA_Request, 91, "1example.com", "nas-9");
                test_eq(0, dispatch(server, msg), "sent to the first proxy");
                r1 = queued(p1);
                id = r1 ? r1->newid : 0;
                p1->reverse_coa_rqs[id].expiry.tv_sec -= 20;
                reverse_coa_expire_client(p1);
                test_ok(r1 && !queued(p1) && p1->reverse_coa_rqs[id].tries == 1, "a tls proxy gets it once");
                reverse_coa_abandon_client(p1);
                r2 = queued(p2);
                freerq(r1);
                if (r2) {
                    reverse_coa_abandon_client(p2);
                    freerq(r2);
                }
            }

            /* switched off: the first answer is the answer */
            reverse_coa_setretry(0);
            msg = request(RAD_CoA_Request, 45, "1example.com", "nas-9");
            test_eq(0, dispatch(server, msg), "sent again");
            rq = queued(p1);
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, make_error_cause_tlv(RAD_Err_Request_Not_Routable), 0);
            sentcount = 0;
            test_ok(forward_coa_response(p1, nak) && sentcount == 1 && !queued(p2), "retry off: 502 relayed");
            radmsg_free(nak);
            freerq(rq);
            reverse_coa_setretry(1);

            freeclient(s2);
            freeclient(s1);
            freeclient(p2);
            freeclient(p1);
        }

        /* a block declaring two realm values that both match is one candidate, not two */
        {
            char *tworealms[] = {"dup.example", "/^dup/", NULL};
            struct client *p3 = newclienttype(RAD_TLS, "p3", NULL, tworealms, "192.0.2.73");
            struct radmsg *nak;

            msg = request(RAD_CoA_Request, 48, "1dup.example", "nas-9");
            test_eq(0, dispatch(server, msg), "sent to the twice-registered proxy");
            rq = queued(p3);
            test_ok(rq != NULL, "it has the request");
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, make_error_cause_tlv(RAD_Err_Request_Not_Routable), 0);
            sentcount = 0;
            test_ok(forward_coa_response(p3, nak) && sentcount == 1 && !queued(p3), "its 502 is relayed, not sent back to it");
            radmsg_free(nak);
            freerq(rq);
            freeclient(p3);
        }

        /* a tls nas without NASidentifier but with addOperatorNASIdentifier is the nas:
           the operator attributes are stripped and it is named by its address */
        {
            char *hoprealm[] = {"hop.example", NULL};
            struct client *plain = newclienttype(RAD_TLS, "plain-nas", NULL, hoprealm, "192.0.2.90");

            plain->conf->add_operator_nas_id = 1;
            strcpy(plain->token, "abcdefabcdef0123");
            msg = request(RAD_CoA_Request, 49, "1hop.example", NULL);
            radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, plain->token), 0);
            test_eq(0, dispatch(server, msg), "the value names the plain nas");
            rq = queued(plain);
            {
                struct radmsg *wire = sentmsg(rq);

                test_ok(wire && !radmsg_gettype(wire, RAD_Attr_Operator_Name) && !radmsg_getexttype(wire, RAD_ExtAttr_Operator_NAS_Identifier), "operator attributes stripped before the nas");
                test_ok(wire && radmsg_gettype(wire, RAD_Attr_NAS_IP_Address), "named by its address");
                radmsg_free(wire);
            }
            freerq(rq);
            freeclient(plain);
        }

        /* a udp nas behind nat: the value names it; the request carries the address the
           nas reports, delivery goes to the address its requests come from */
        {
            char *natrealm[] = {"nat.example", NULL};
            struct client *natnas = newclienttype(RAD_UDP, "natblock", NULL, natrealm, "198.51.100.7");
            struct radmsg *acct = request(RAD_Accounting_Request, 5, NULL, NULL);
            uint8_t priv[4] = {10, 0, 0, 5};

            reverse_coa_settokenkey("sixteen-char-key");
            radmsg_add(acct, maketlv(RAD_Attr_NAS_IP_Address, 4, priv), 0);
            learn_nas_identity(natnas, acct);
            radmsg_free(acct);
            msg = request(RAD_CoA_Request, 50, "1nat.example", NULL);
            radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, natnas->token), 0);
            radmsg_add(msg, maketlv(RAD_Attr_NAS_IP_Address, 4, priv), 0);
            test_eq(0, dispatch(server, msg), "udp nas behind nat reached by its value");
            rq = queued(natnas);
            test_ok(rq != NULL, "delivered to the entry");
            freerq(rq);
            freeclient(natnas);
            reverse_coa_settokenkey(NULL);
        }

        /* never back to the sender */
        origin = newrequest();
        origin->from = nas;
        origin->msg = request(RAD_CoA_Request, 18, "1example.com", "nas-1");
        test_eq(RAD_Err_Request_Not_Routable, route_reverse_coa_from_client(origin), "not back to the sender");
        test_ok(!queued(nas), "nothing queued for the sender");
        freerq(origin);
        origin = newrequest();
        origin->from = proxy;
        origin->msg = request(RAD_CoA_Request, 19, NULL, "nas-1");
        test_eq(RAD_Err_Request_Not_Routable, route_reverse_coa_from_client(origin), "client request without operator-name 502");
        test_ok(!queued(nas), "nothing queued without operator-name");
        freerq(origin);
    }

    /* duplicates */
    {
        struct radmsg *msg = request(RAD_CoA_Request, 20, "1example.org", NULL), *nak;
        struct tlv *attr;
        uint8_t *buf, *copy;
        int len = radmsg2buf(msg, secret, secretlen, &buf);

        copy = malloc(len);
        memcpy(copy, buf, len);
        sentcount = 0;
        test_ok(try_handle_reverse_coa_request(server, copy, len), "request taken");
        nak = sentcount ? buf2radmsg(sentbuf, sentlen, secret, secretlen, msg->auth) : NULL;
        attr = nak ? radmsg_gettype(nak, RAD_Attr_Error_Cause) : NULL;
        test_ok(nak && nak->code == RAD_CoA_NAK && nak->id == 20 && nak->authstate == RSP_RADMSG_MSGAUTH_VALID, "nak signed for the server");
        test_ok(attr && tlv2longint(attr) == RAD_Err_Request_Not_Routable, "error-cause 502");
        radmsg_free(nak);
        test_ok(server->reverse_coa_seen[20].occupied && server->reverse_coa_seen[20].replybuf, "slot holds the reply");
        copy = malloc(len);
        memcpy(copy, buf, len);
        test_ok(try_handle_reverse_coa_request(server, copy, len) && sentcount == 2, "duplicate answered from the slot");
        test_eq(1, _internal_is_coa_duplicate(server, msg), "duplicate");
        msg->auth[0] ^= 0xff;
        test_eq(0, _internal_is_coa_duplicate(server, msg), "other authenticator is new");
        msg->auth[0] ^= 0xff;
        server->reverse_coa_seen[20].received -= 300;
        test_ok(!_internal_is_coa_duplicate(server, msg) && !server->reverse_coa_seen[20].occupied, "expired slot cleared");
        _internal_record_coa_dedup(server, 20, msg->auth);
        test_ok(server->reverse_coa_seen[20].occupied && !server->reverse_coa_seen[20].replybuf, "recorded without a reply");
        test_eq(1, _internal_is_coa_duplicate(server, msg), "duplicate while pending");
        free(buf);
        radmsg_free(msg);

        /* event-timestamp within the window */
        msg = request(RAD_CoA_Request, 21, "1example.org", NULL);
        radmsg_add(msg, maketlvlongint(RAD_Attr_Event_Timestamp, (uint32_t)time(NULL) - 3600), 0);
        len = radmsg2buf(msg, secret, secretlen, &buf);
        sentcount = 0;
        test_ok(try_handle_reverse_coa_request(server, buf, len) && !sentcount && !server->reverse_coa_seen[21].occupied, "stale event-timestamp dropped");
        radmsg_free(msg);
        msg = request(RAD_CoA_Request, 22, "1example.org", NULL);
        radmsg_add(msg, maketlvlongint(RAD_Attr_Event_Timestamp, (uint32_t)time(NULL)), 0);
        len = radmsg2buf(msg, secret, secretlen, &buf);
        test_ok(try_handle_reverse_coa_request(server, buf, len) && sentcount == 1, "current event-timestamp taken");
        radmsg_free(msg);
    }

    /* response pairing */
    {
        struct radmsg *msg = request(RAD_Disconnect_Request, 30, "1example.com", "nas-1"), *resp, *back;
        struct request *rq, *origin;
        uint8_t auth[16], id;

        memcpy(auth, msg->auth, 16);
        test_eq(0, dispatch(server, msg), "disconnect sent");
        rq = queued(nas);
        id = rq ? rq->newid : 0;
        freerq(rq);
        resp = radmsg_init(RAD_CoA_ACK, id, NULL);
        test_ok(!forward_coa_response(nas, resp) && nas->reverse_coa_rqs[id].rq, "coa-ack does not answer a disconnect");
        resp->code = RAD_Disconnect_ACK;
        sentcount = 0;
        test_ok(forward_coa_response(nas, resp) && !nas->reverse_coa_rqs[id].rq, "disconnect-ack answers");
        back = sentcount ? buf2radmsg(sentbuf, sentlen, secret, secretlen, auth) : NULL;
        test_ok(back && back->code == RAD_Disconnect_ACK && back->id == 30 && back->authstate == RSP_RADMSG_MSGAUTH_VALID, "relayed under the original id");
        test_ok(!forward_coa_response(nas, resp), "nothing pending for the id");
        radmsg_free(back);
        radmsg_free(resp);

        /* a request from a client is answered by the response */
        origin = newrequest();
        origin->from = proxy;
        origin->msg = request(RAD_Disconnect_Request, 31, "1example.com", "nas-1");
        test_eq(0, route_reverse_coa_from_client(origin), "client request routed");
        rq = queued(nas);
        id = rq ? rq->newid : 0;
        test_ok(rq && rq->origin == origin, "origin kept");
        freerq(rq);
        resp = radmsg_init(RAD_Disconnect_ACK, id, NULL);
        test_ok(forward_coa_response(nas, resp), "answered");
        rq = queued(proxy);
        test_ok(rq == origin && rq->replybuf[0] == RAD_Disconnect_ACK && rq->replybuf[1] == 31, "client request answered");
        freerq(rq);
        freerq(origin);
        radmsg_free(resp);
    }

    /* the originator's Proxy-State: removed from what a nas gets, back on every answer
       (rfc 5176 3.1), whichever way the request reached the nas; left alone on the way
       to a proxy. the udp block path (send_to_udp_block) shares send_one_route() and is
       not reachable here, it needs the global client block list */
    {
        static char *edgerealm[] = {"Example.COM", NULL};
        struct client *edge;
        struct radmsg *msg, *sent, *resp, *back;
        struct request *rq;
        struct tlv *ps;
        uint8_t auth[16];
        char saved[REVERSE_COA_TOKEN_LEN + 1];
        int i;

        /* three ways to the nas: named in its realm, by the token, without operator-name;
           the answer an ack twice and a nak the third time */
        for (i = 0; i < 3; i++) {
            strcpy(saved, nas->token);
            if (i == 1) {
                strcpy(nas->token, "0123456789abcdef");
                msg = request(RAD_Disconnect_Request, 70 + i, "1example.com", NULL);
                radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, (void *)"0123456789abcdef"), 0);
            } else
                msg = request(RAD_Disconnect_Request, 70 + i, i == 2 ? NULL : "1example.com", "nas-1");
            radmsg_add(msg, maketlv(RAD_Attr_Proxy_State, 4, (void *)"\xde\xad\xbe\xef"), 0);
            memcpy(auth, msg->auth, 16);
            test_eq(0, dispatch(server, msg), i == 0 ? "proxy-state: named nas" : i == 1 ? "proxy-state: by token"
                                                                                         : "proxy-state: without operator-name");
            rq = queued(nas);
            sent = sentmsg(rq);
            test_ok(sent && !radmsg_gettype(sent, RAD_Attr_Proxy_State), "the nas gets the request without proxy-state");
            test_ok(rq && rq->plan, "the request as received stays with the plan");
            radmsg_free(sent);
            resp = radmsg_init(i == 2 ? RAD_Disconnect_NAK : RAD_Disconnect_ACK, rq ? rq->newid : 0, NULL);
            if (i == 2)
                radmsg_add(resp, make_error_cause_tlv(503), 0); /* Session Context Not Found, rfc 5176 3.5 */
            sentcount = 0;
            test_ok(forward_coa_response(nas, resp) && sentcount == 1, "answer relayed");
            back = buf2radmsg(sentbuf, sentlen, secret, secretlen, auth);
            ps = back ? radmsg_gettype(back, RAD_Attr_Proxy_State) : NULL;
            test_ok(back && back->id == 70 + i && ps && ps->l == 4 && !memcmp(ps->v, "\xde\xad\xbe\xef", 4),
                    i == 2 ? "the nak carries the originator's proxy-state" : "the ack carries the originator's proxy-state");
            radmsg_free(back);
            radmsg_free(resp);
            freerq(rq);
            strcpy(nas->token, saved);
        }

        /* the proxy's own 502 after no answer carries it too (the nas is the realm's only
           candidate here, the proxy below comes after) */
        msg = request(RAD_Disconnect_Request, 73, "1example.com", "nas-1");
        radmsg_add(msg, maketlv(RAD_Attr_Proxy_State, 4, (void *)"\xde\xad\xbe\xef"), 0);
        memcpy(auth, msg->auth, 16);
        test_eq(0, dispatch(server, msg), "proxy-state: sent, to go unanswered");
        rq = queued(nas);
        nas->reverse_coa_rqs[rq ? rq->newid : 0].expiry.tv_sec = time(NULL) - 1;
        sentcount = 0;
        reverse_coa_expire_client(nas);
        test_ok(sentcount == 1, "502 to the server at expiry");
        back = buf2radmsg(sentbuf, sentlen, secret, secretlen, auth);
        ps = back ? radmsg_gettype(back, RAD_Attr_Proxy_State) : NULL;
        test_ok(back && back->code == RAD_Disconnect_NAK && back->id == 73 && ps && ps->l == 4 && !memcmp(ps->v, "\xde\xad\xbe\xef", 4),
                "the 502 carries the originator's proxy-state");
        radmsg_free(back);
        freerq(rq);

        /* a proxy of the realm gets it as it came and its answer is relayed with the one copy */
        edge = newclienttype(RAD_TLS, "edge", NULL, edgerealm, "192.0.2.61");
        msg = request(RAD_Disconnect_Request, 74, "1example.com", "nas-9");
        radmsg_add(msg, maketlv(RAD_Attr_Proxy_State, 4, (void *)"\xde\xad\xbe\xef"), 0);
        memcpy(auth, msg->auth, 16);
        test_eq(0, dispatch(server, msg), "proxy-state: to a proxy of the realm");
        rq = queued(edge);
        sent = sentmsg(rq);
        ps = sent ? radmsg_gettype(sent, RAD_Attr_Proxy_State) : NULL;
        test_ok(ps && ps->l == 4 && !memcmp(ps->v, "\xde\xad\xbe\xef", 4), "the proxy gets the request with proxy-state");
        radmsg_free(sent);
        resp = radmsg_init(RAD_Disconnect_ACK, rq ? rq->newid : 0, NULL);
        radmsg_add(resp, maketlv(RAD_Attr_Proxy_State, 4, (void *)"\xde\xad\xbe\xef"), 0);
        sentcount = 0;
        test_ok(forward_coa_response(edge, resp) && sentcount == 1, "the proxy's ack relayed");
        back = buf2radmsg(sentbuf, sentlen, secret, secretlen, auth);
        {
            struct list_node *n;
            int copies = 0;

            for (n = back ? list_first(back->attrs) : NULL; n; n = list_next(n))
                if (((struct tlv *)n->data)->t == RAD_Attr_Proxy_State)
                    copies++;
            test_eq(1, copies, "one proxy-state on the relayed answer");
        }
        radmsg_free(back);
        radmsg_free(resp);
        freerq(rq);
        freeclient(edge);
    }

    /* what a proxy connection has carried: learned from its requests, under the realm */
    {
        static char *tworealms[] = {"Example.COM", "other.example", NULL};
        struct client *p1 = newclienttype(RAD_TLS, "p1", NULL, literalrealm, "192.0.2.71");
        struct client *p2 = newclienttype(RAD_TLS, "p2", NULL, tworealms, "192.0.2.72");
        struct client *wide = newclienttype(RAD_TLS, "wide", NULL, regexprealm, "192.0.2.73");
        struct radmsg *msg;
        time_t t;
        char longoni[REVERSE_COA_ONI_MAX + 2], label[40];
        int i;

        carry(p1, "1example.com", "store-17", "oni-a", "10.0.0.1");
        test_eq(3, remembered(p1), "an access-request leaves three identifiers");
        test_ok(seen_of(p1, "example.com", REVERSE_COA_ID_ONI, "oni-a") && seen_of(p1, "example.com", REVERSE_COA_ID_NASID, "store-17") &&
                    seen_ip4(p1, "example.com", "10.0.0.1"),
                "operator-nas-identifier, nas-identifier and address, under the realm");
        t = seen_of(p1, "example.com", REVERSE_COA_ID_NASID, "store-17");
        _internal_reverse_coa_identifier_set_seen(p1, "example.com", REVERSE_COA_ID_NASID, "store-17", 8, t - 100);
        carry(p1, "1example.com", "store-17", "oni-a", "10.0.0.1");
        test_ok(remembered(p1) == 3 && seen_of(p1, "example.com", REVERSE_COA_ID_NASID, "store-17") >= t, "the same again: refreshed, not doubled");
        msg = carried(RAD_Accounting_Request, 2, "1example.com", "store-18", NULL, 0, NULL);
        learn_reverse_coa_identifiers(p1, msg);
        radmsg_free(msg);
        test_eq(4, remembered(p1), "an accounting-request too");

        /* the realm name is no identifier; the block must be registered for the realm;
           without operator-name nothing */
        carry(p1, "1example.com", "Example.com", "oni-c", NULL);
        test_ok(!seen_of(p1, "example.com", REVERSE_COA_ID_NASID, "Example.com") && seen_of(p1, "example.com", REVERSE_COA_ID_ONI, "oni-c"),
                "a nas-identifier equal to the realm is not kept, the rest is");
        carry(wide, "1ap.example.net", "example.net", NULL, NULL);
        test_eq(1, remembered(wide), "a regexp realm: the realm as operator-name carries it is excluded only");
        {
            static char *ns4realm[] = {"4EXAMPLE:XX", NULL};
            struct client *ns4 = newclienttype(RAD_TLS, "ns4", NULL, ns4realm, "192.0.2.78");

            carry(ns4, "4EXAMPLE:XX", "EXAMPLE:XX", NULL, "10.0.0.8");
            test_ok(!seen_of(ns4, "4EXAMPLE:XX", REVERSE_COA_ID_NASID, "EXAMPLE:XX") && seen_ip4(ns4, "4EXAMPLE:XX", "10.0.0.8"),
                    "a nas-identifier equal to the operator-name without its namespace octet is not kept");
            freeclient(ns4);
        }
        carry(p2, "1ap.example.net", "other.example", NULL, "10.0.0.5");
        test_ok(!seen_of(p2, "ap.example.net", REVERSE_COA_ID_NASID, "other.example") && !seen_ip4(p2, "ap.example.net", "10.0.0.5"),
                "a realm the block is not registered for: nothing");
        carry(p2, "4EXAMPLE:XX", "example.org", NULL, NULL);
        test_eq(0, remembered(p2), "an operator-name realm the block is not registered for: nothing");
        carry(p2, "1other.example", "store-p2", NULL, NULL);
        test_ok(remembered(p2) == 1 && seen_of(p2, "other.example", REVERSE_COA_ID_NASID, "store-p2"), "and its second realm it does learn");
        carry(p1, NULL, "store-19", "oni-d", "10.0.0.2");
        test_ok(!seen_of(p1, "example.com", REVERSE_COA_ID_NASID, "store-19"), "without operator-name nothing is learned");

        /* lengths and shapes of the operator-nas-identifier */
        memset(longoni, 'x', sizeof(longoni));
        msg = carried(RAD_Access_Request, 4, "1example.com", NULL, longoni, REVERSE_COA_ONI_MAX, NULL);
        learn_reverse_coa_identifiers(p1, msg);
        radmsg_free(msg);
        test_ok(_internal_reverse_coa_identifier_seen(p1, "example.com", REVERSE_COA_ID_ONI, longoni, REVERSE_COA_ONI_MAX), "64 octets learned");
        msg = carried(RAD_Access_Request, 5, "1example.com", NULL, longoni, REVERSE_COA_ONI_MAX + 1, NULL);
        learn_reverse_coa_identifiers(p1, msg);
        radmsg_free(msg);
        test_ok(!_internal_reverse_coa_identifier_seen(p1, "example.com", REVERSE_COA_ID_ONI, longoni, REVERSE_COA_ONI_MAX + 1), "65 octets not learned");
        msg = carried(RAD_Access_Request, 6, "1example.com", NULL, "first", 5, NULL);
        radmsg_add(msg, makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, 6, (void *)"second"), 0);
        learn_reverse_coa_identifiers(p1, msg);
        radmsg_free(msg);
        test_ok(seen_of(p1, "example.com", REVERSE_COA_ID_ONI, "first") && !seen_of(p1, "example.com", REVERSE_COA_ID_ONI, "second"), "the first instance only");
        carry(p1, "1example.com", "oni-a", NULL, NULL);
        test_ok(seen_of(p1, "example.com", REVERSE_COA_ID_NASID, "oni-a") && seen_of(p1, "example.com", REVERSE_COA_ID_ONI, "oni-a"), "the same octets as two kinds are two entries");

        /* addresses that name nothing outside their host; a v4-mapped v6 address is v4 */
        i = remembered(p1);
        carry(p1, "1example.com", NULL, NULL, "127.0.0.1");
        carry(p1, "1example.com", NULL, NULL, "0.0.0.0");
        carry(p1, "1example.com", NULL, NULL, "169.254.1.1");
        carry(p1, "1example.com", NULL, NULL, "224.0.0.1");
        test_eq(i, remembered(p1), "loopback, unspecified, link-local and multicast v4 not kept");
        {
            static const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 3};
            static const uint8_t ll[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
            static const uint8_t ula[16] = {0xfd, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7};

            msg = carried(RAD_Access_Request, 7, "1example.com", NULL, NULL, 0, NULL);
            radmsg_add(msg, maketlv(RAD_Attr_NAS_IPv6_Address, 16, (void *)mapped), 0);
            learn_reverse_coa_identifiers(p1, msg);
            radmsg_free(msg);
            test_ok(seen_ip4(p1, "example.com", "10.0.0.3"), "a v4-mapped nas-ipv6-address is kept as the v4 address");
            msg = carried(RAD_Access_Request, 8, "1example.com", NULL, NULL, 0, NULL);
            radmsg_add(msg, maketlv(RAD_Attr_NAS_IPv6_Address, 16, (void *)ll), 0);
            learn_reverse_coa_identifiers(p1, msg);
            radmsg_free(msg);
            test_ok(!_internal_reverse_coa_identifier_seen(p1, "example.com", REVERSE_COA_ID_NASIP6, ll, 16), "a link-local v6 address not kept");
            msg = carried(RAD_Access_Request, 9, "1example.com", NULL, NULL, 0, NULL);
            radmsg_add(msg, maketlv(RAD_Attr_NAS_IPv6_Address, 16, (void *)ula), 0);
            learn_reverse_coa_identifiers(p1, msg);
            radmsg_free(msg);
            test_ok(_internal_reverse_coa_identifier_seen(p1, "example.com", REVERSE_COA_ID_NASIP6, ula, 16), "a routable v6 address kept");
        }

        /* not a proxy of a realm: nothing; off: nothing */
        carry(nas, "1example.com", "store-20", "oni-e", NULL);
        test_eq(0, remembered(nas), "a nas learns nothing into the set");
        p2->conf->reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_OFF;
        carry(p2, "1example.com", "store-21", NULL, NULL);
        test_ok(!seen_of(p2, "example.com", REVERSE_COA_ID_NASID, "store-21"), "off: nothing learned");
        p2->conf->reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_UNSET;

        /* the bound: the oldest entry of the lowest precedence goes first */
        {
            struct client *big = newclienttype(RAD_TLS, "big", NULL, literalrealm, "192.0.2.75");

            carry(big, "1example.com", NULL, "oni-keep", "10.0.0.1");
            _internal_reverse_coa_identifier_set_seen(big, "example.com", REVERSE_COA_ID_ONI, "oni-keep", 8, 1);
            for (i = 0; i < REVERSE_COA_IDENTIFIERS - 2; i++) {
                snprintf(label, sizeof(label), "s%06d", i);
                carry(big, "1example.com", label, NULL, NULL);
            }
            test_eq(REVERSE_COA_IDENTIFIERS, remembered(big), "full");
            _internal_reverse_coa_identifier_set_seen(big, "example.com", REVERSE_COA_ID_NASID, "s000000", 7, 2);
            _internal_reverse_coa_identifier_set_seen(big, "example.com", REVERSE_COA_ID_NASID, "s000001", 7, 3);
            carry(big, "1example.com", "new-1", NULL, NULL);
            test_ok(remembered(big) == REVERSE_COA_IDENTIFIERS && !seen_ip4(big, "example.com", "10.0.0.1") && seen_of(big, "example.com", REVERSE_COA_ID_NASID, "new-1"),
                    "at the bound the address entry goes first");
            carry(big, "1example.com", "s000000", NULL, NULL); /* refreshed: no longer the oldest */
            carry(big, "1example.com", "new-2", NULL, NULL);
            test_ok(seen_of(big, "example.com", REVERSE_COA_ID_NASID, "s000000") && !seen_of(big, "example.com", REVERSE_COA_ID_NASID, "s000001"),
                    "then the oldest nas-identifier entry, not the refreshed one");
            test_ok(seen_of(big, "example.com", REVERSE_COA_ID_ONI, "oni-keep"), "the operator-nas-identifier entry outlives them");
            freeclient(big);
        }

        /* ReverseCoAMaxIdentifiers on the block */
        {
            struct client *few = newclienttype(RAD_TLS, "few", NULL, literalrealm, "192.0.2.76");

            few->conf->reverse_coa_max_identifiers = 100;
            for (i = 0; i < 150; i++) {
                snprintf(label, sizeof(label), "f%03d", i);
                carry(few, "1example.com", label, NULL, NULL);
            }
            test_eq(100, remembered(few), "the limit of the block");
            test_ok(seen_of(few, "example.com", REVERSE_COA_ID_NASID, "f149") != 0, "the newest is there");
            freeclient(few);
        }

        free_reverse_coa_identifiers(p1);
        test_ok(!p1->identifiers && !remembered(p1), "freed with the connection");
        freeclient(wide);
        freeclient(p2);
        freeclient(p1);
    }

    /* the connection that carried the identifier gets the request first */
    {
        struct client *p1 = newclienttype(RAD_TLS, "p1", NULL, literalrealm, "192.0.2.71");
        struct client *p2 = newclienttype(RAD_TLS, "p2", NULL, literalrealm, "192.0.2.72");
        struct client *p3 = newclienttype(RAD_TLS, "p3", NULL, literalrealm, "192.0.2.73");
        struct client *first;
        struct radmsg *nak;
        struct request *rq, *rq2;
        int i;

        /* nothing learned: the order they registered */
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 80, "1example.com", "store-17", "oni-a", 5, NULL)), "nothing learned");
        rq = queued(p1);
        test_ok(rq && !queued(p2) && !queued(p3), "the first registered");
        answered(rq);

        carry(p2, "1example.com", "store-17", "oni-a", "10.0.0.1");
        carry(p3, "1example.com", "store-18", "oni-b", "10.0.0.2");
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 81, "1example.com", NULL, "oni-a", 5, NULL)), "by operator-nas-identifier");
        rq = queued(p2);
        test_ok(rq && !queued(p1) && !queued(p3), "the connection that carried it");
        /* the others follow in the plan: a 502 moves the request on, to p1 then p3 */
        nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
        radmsg_add(nak, make_error_cause_tlv(RAD_Err_Request_Not_Routable), 0);
        sentcount = 0;
        test_ok(forward_coa_response(p2, nak) && !sentcount, "its 502 is not the answer");
        rq2 = queued(p1);
        test_ok(rq2 && rq2->rqid == 81 && !queued(p3), "the next in registration order gets a fresh request");
        radmsg_free(nak);
        answered(rq);
        answered(rq2);

        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 82, "1example.com", "store-18", NULL, 0, NULL)), "by nas-identifier");
        rq = queued(p3);
        test_ok(rq != NULL, "the connection that carried the nas-identifier");
        test_ok(!queued(p1), "nothing at the first registered");
        test_ok(!queued(p2), "nothing at the one that carried the other");
        answered(rq);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 83, "1example.com", NULL, NULL, 0, "10.0.0.2")), "by address");
        rq = queued(p3);
        test_ok(rq && !queued(p1) && !queued(p2), "the connection that carried the address");
        answered(rq);

        /* precedence: the operator-nas-identifier on p2, the nas-identifier on p3 */
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 84, "1example.com", "store-18", "oni-a", 5, NULL)), "both identifiers");
        rq = queued(p2);
        test_ok(rq && !queued(p3), "operator-nas-identifier before nas-identifier");
        answered(rq);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 85, "1example.com", "store-18", "oni-z", 5, "10.0.0.1")), "an unknown operator-nas-identifier, nas-identifier and address");
        rq = queued(p3);
        test_ok(rq && !queued(p2), "nas-identifier before address");
        answered(rq);

        /* recency: both carried it, the one that carried it last first */
        carry(p1, "1example.com", "store-18", NULL, NULL);
        _internal_reverse_coa_identifier_set_seen(p3, "example.com", REVERSE_COA_ID_NASID, "store-18", 8, time(NULL) - 60);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 86, "1example.com", "store-18", NULL, 0, NULL)), "two carried it");
        rq = queued(p1);
        test_ok(rq && !queued(p3), "the more recent one first");
        answered(rq);
        _internal_reverse_coa_identifier_set_seen(p1, "example.com", REVERSE_COA_ID_NASID, "store-18", 8, time(NULL) - 120);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 87, "1example.com", "store-18", NULL, 0, NULL)), "the other is more recent now");
        rq = queued(p3);
        test_ok(rq && !queued(p1), "and goes first");
        answered(rq);

        /* a nas-identifier every connection of the realm carried: the most recent carrier
           still, as for any duplicate (the realm-name case the proxy cannot recognise ends
           here too, with the others behind it in the plan) */
        carry(p2, "1example.com", "common", NULL, NULL);
        carry(p1, "1example.com", "common", NULL, NULL);
        carry(p3, "1example.com", "common", NULL, NULL);
        _internal_reverse_coa_identifier_set_seen(p1, "example.com", REVERSE_COA_ID_NASID, "common", 6, time(NULL) - 100);
        _internal_reverse_coa_identifier_set_seen(p3, "example.com", REVERSE_COA_ID_NASID, "common", 6, time(NULL) - 50);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 100, "1example.com", "common", NULL, 0, NULL)), "all carried it");
        rq = queued(p2);
        test_ok(rq && !queued(p3) && !queued(p1), "every connection carried it: the most recent carrier, as for any duplicate");
        answered(rq);

        /* the realm is in the key */
        {
            static char *bothrealms[] = {"Example.COM", "other.example", NULL};
            struct client *p4 = newclienttype(RAD_TLS, "p4", NULL, bothrealms, "192.0.2.74");

            carry(p4, "1other.example", "store-17", NULL, NULL);
            test_eq(0, dispatch(server, carried(RAD_CoA_Request, 88, "1example.com", "store-17", NULL, 0, NULL)), "learned under another realm");
            rq = queued(p2);
            test_ok(rq && !queued(p4), "does not count: the connection that carried it under this realm");
            answered(rq);
            freeclient(p4);
        }

        /* a nas named by the request and a proxy that carried its operator-nas-identifier */
        carry(p1, "1example.com", "store-30", "nas-1", "10.0.0.7");
        nas->last_request = time(NULL);
        _internal_reverse_coa_identifier_set_seen(p1, "example.com", REVERSE_COA_ID_ONI, "nas-1", 5, nas->last_request);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 89, "1example.com", "nas-1", "nas-1", 5, NULL)), "nas named, proxy carried the same value");
        rq = queued(nas);
        first = rq ? nas : NULL;
        if (!rq)
            rq = queued(p1);
        test_ok(rq && first == nas, "equal class, the nas registered first wins the tie");
        answered(rq);
        _internal_reverse_coa_identifier_set_seen(p1, "example.com", REVERSE_COA_ID_ONI, "nas-1", 5, time(NULL) + 5);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 90, "1example.com", "nas-1", "nas-1", 5, NULL)), "the proxy carried it more recently");
        rq = queued(p1);
        test_ok(rq && !queued(nas), "and goes first");
        answered(rq);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 91, "1example.com", "nas-1", NULL, 0, NULL)), "named by nas-identifier only");
        rq = queued(nas);
        test_ok(rq && !queued(p1), "the nas before every proxy");
        answered(rq);
        /* a 502 from the nas moves the request to the proxy after it in the plan */
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 92, "1example.com", "nas-1", NULL, 0, NULL)), "named nas in a plan");
        rq = queued(nas);
        nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
        radmsg_add(nak, make_error_cause_tlv(RAD_Err_Request_Not_Routable), 0);
        sentcount = 0;
        test_ok(forward_coa_response(nas, nak) && !sentcount, "a 502 from the nas connection is not relayed");
        rq2 = queued(p1);
        test_ok(rq2 && rq2->rqid == 92, "the proxy after it gets a fresh request");
        radmsg_free(nak);
        answered(rq);
        answered(rq2);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 93, "1example.com", "nas-1", NULL, 0, NULL)), "named nas again");
        rq = queued(nas);
        nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
        radmsg_add(nak, make_error_cause_tlv(RAD_Err_NAS_Identification_Mismatch), 0);
        sentcount = 0;
        test_ok(forward_coa_response(nas, nak) && sentcount == 1 && !queued(p1), "its 403 is relayed");
        radmsg_free(nak);
        answered(rq);

        /* the modes: off and log keep the order they registered */
        for (i = 0; i < 2; i++) {
            p1->conf->reverse_coa_identifiers = p2->conf->reverse_coa_identifiers = p3->conf->reverse_coa_identifiers =
                i ? RSP_REVERSE_COA_IDENTIFIERS_LOG : RSP_REVERSE_COA_IDENTIFIERS_OFF;
            test_eq(0, dispatch(server, carried(RAD_CoA_Request, 94 + i, "1example.com", "store-18", NULL, 0, NULL)), i ? "log" : "off");
            rq = queued(p1);
            test_ok(rq && !queued(p3), i ? "log: routed as before" : "off: routed as before");
            answered(rq);
        }
        p1->conf->reverse_coa_identifiers = p2->conf->reverse_coa_identifiers = p3->conf->reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_UNSET;

        /* a nas with a NASidentifier longer than a learned value may be, named by it in
           the operator-nas-identifier: routed, and nothing to print for the key */
        {
            static char longid[80];
            struct client *longnas;

            memset(longid, 'n', sizeof(longid) - 1);
            longnas = newclient("longnas", longid, literalrealm, "192.0.2.99");
            test_eq(0, dispatch(server, carried(RAD_CoA_Request, 101, "1example.com", NULL, longid, sizeof(longid) - 1, NULL)), "a 79-octet operator-nas-identifier naming a configured nas");
            rq = queued(longnas);
            test_ok(rq && !queued(p1), "the nas, by its NASidentifier");
            answered(rq);
            freeclient(longnas);
        }

        /* the connection that carried it goes away: the next carrier, then the rest in the
           order they registered; nothing remembers what only it carried */
        carry(p2, "1example.com", "store-18", NULL, NULL);
        carry(p3, "1example.com", "store-99", NULL, NULL);
        freeclient(p3);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 96, "1example.com", "store-18", NULL, 0, NULL)), "carrier gone");
        rq = queued(p2);
        test_ok(rq && !queued(p1), "the one that carried it last among the rest");
        answered(rq);
        test_eq(0, dispatch(server, carried(RAD_CoA_Request, 97, "1example.com", "store-99", NULL, 0, NULL)), "what only the gone one carried");
        rq = queued(p1);
        test_ok(rq && !queued(p2), "nothing remembers it: the order they registered");
        answered(rq);

        /* literal realms before regexps, also when the regexp one has sent the identifiers
           of the nas; between two regexps the identifier decides */
        {
            static char *catchall[] = {"/\\.biz$/", NULL}, *named[] = {"example.biz", NULL};
            struct client *w = newclienttype(RAD_TLS, "w", NULL, catchall, "192.0.2.51");
            struct client *e = newclienttype(RAD_TLS, "e", NULL, named, "192.0.2.52");
            struct client *w2 = newclienttype(RAD_TLS, "w2", NULL, catchall, "192.0.2.53");
            struct client *e2 = newclienttype(RAD_TLS, "e2", NULL, named, "192.0.2.54");
            struct radmsg *nak;

            carry(w, "1example.biz", "store-40", "oni-40", NULL);
            test_eq(0, dispatch(server, carried(RAD_CoA_Request, 97, "1example.biz", "store-40", "oni-40", 6, NULL)), "only the regexp one has sent it");
            rq = queued(e);
            test_ok(rq && !queued(w) && !queued(w2) && !queued(e2), "the literal one first, as it registered");
            /* a 502 from it, then the other literal one, then the catch-all that carried it */
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, maketlvlongint(RAD_Attr_Error_Cause, RAD_Err_Request_Not_Routable), 0);
            forward_coa_response(e, nak);
            radmsg_free(nak);
            freerq(rq);
            rq = queued(e2);
            test_ok(rq && !queued(w) && !queued(w2), "after a 502 the other literal one");
            nak = radmsg_init(RAD_CoA_NAK, rq ? rq->newid : 0, NULL);
            radmsg_add(nak, maketlvlongint(RAD_Attr_Error_Cause, RAD_Err_Request_Not_Routable), 0);
            forward_coa_response(e2, nak);
            radmsg_free(nak);
            freerq(rq);
            rq = queued(w);
            test_ok(rq && !queued(w2), "then the regexp one that has sent it");
            answered(rq);

            carry(e2, "1example.biz", "store-40", NULL, NULL);
            carry(w, "1example.biz", "store-40", NULL, NULL);
            test_eq(0, dispatch(server, carried(RAD_CoA_Request, 98, "1example.biz", "store-40", "oni-40", 6, NULL)), "a literal and a regexp one have sent it");
            rq = queued(e2);
            test_ok(rq && !queued(e) && !queued(w), "the literal one, also with the lower identifier");
            answered(rq);

            freeclient(e);
            freeclient(e2);
            carry(w2, "1example.biz", "store-41", NULL, NULL);
            test_eq(0, dispatch(server, carried(RAD_CoA_Request, 99, "1example.biz", "store-41", NULL, 0, NULL)), "two regexp ones");
            rq = queued(w2);
            test_ok(rq && !queued(w), "the one that has sent it");
            answered(rq);
            freeclient(w2);
            freeclient(w);
        }

        /* ten proxies, the identifier on the tenth: it is first */
        {
            struct client *many[10];

            for (i = 0; i < 10; i++) {
                char name[8], addr[24];

                snprintf(name, sizeof(name), "m%d", i);
                snprintf(addr, sizeof(addr), "192.0.2.%d", 100 + i);
                many[i] = newclienttype(RAD_TLS, strdup(name), NULL, literalrealm, addr);
            }
            carry(many[9], "1example.com", "store-50", NULL, NULL);
            test_eq(0, dispatch(server, carried(RAD_CoA_Request, 99, "1example.com", "store-50", NULL, 0, NULL)), "ten candidates");
            rq = queued(many[9]);
            test_ok(rq && !queued(p1) && !queued(many[0]), "the tenth, which carried it, is first");
            answered(rq);
            for (i = 0; i < 10; i++) {
                free(many[i]->conf->name);
                freeclient(many[i]);
            }
        }

        freeclient(p2);
        freeclient(p1);
    }

    /* the cost of a populated realm: 50 connections with full sets, a hit on the last
       and a miss on every kind; timings for the log, not asserted */
    {
        struct client *many[50];
        struct request *rq;
        struct radmsg *ack;
        struct timeval t0, t1;
        char label[40], addr[24];
        int i, j, ok = 1;
        long hit, miss;

        for (i = 0; i < 50; i++) {
            snprintf(label, sizeof(label), "c%02d", i);
            snprintf(addr, sizeof(addr), "192.0.3.%d", i + 1);
            many[i] = newclienttype(RAD_TLS, strdup(label), NULL, literalrealm, addr);
            for (j = 0; j < REVERSE_COA_IDENTIFIERS; j++) {
                snprintf(label, sizeof(label), "n%02d-%06d", i, j);
                carry(many[i], "1example.com", label, NULL, NULL);
            }
        }
        test_eq(REVERSE_COA_IDENTIFIERS, remembered(many[49]), "fifty full sets");
        gettimeofday(&t0, NULL);
        for (i = 0; i < 1000 && ok; i++) {
            snprintf(label, sizeof(label), "n49-%06d", REVERSE_COA_IDENTIFIERS - 1);
            ok = dispatch(server, carried(RAD_CoA_Request, i & 0xff, "1example.com", label, NULL, 0, NULL)) == 0;
            rq = queued(many[49]);
            ok = ok && rq != NULL;
            if (rq) { /* answered, so the slot is free again */
                ack = radmsg_init(RAD_CoA_ACK, rq->newid, NULL);
                forward_coa_response(many[49], ack);
                radmsg_free(ack);
            }
            freerq(rq);
        }
        gettimeofday(&t1, NULL);
        hit = (t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_usec - t0.tv_usec);
        test_ok(ok, "a thousand hits on the last connection, each routed to it");
        gettimeofday(&t0, NULL);
        for (i = 0; i < 1000 && ok; i++) {
            ok = dispatch(server, carried(RAD_CoA_Request, i & 0xff, "1example.com", "nowhere", "oni-none", 8, "10.9.9.9")) == 0;
            rq = queued(many[0]);
            ok = ok && rq != NULL;
            if (rq) {
                ack = radmsg_init(RAD_CoA_ACK, rq->newid, NULL);
                forward_coa_response(many[0], ack);
                radmsg_free(ack);
            }
            freerq(rq);
        }
        gettimeofday(&t1, NULL);
        miss = (t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_usec - t0.tv_usec);
        test_ok(ok, "a thousand misses, each routed in registration order");
        printf("# cost: %d connections x %d entries, hit %ld us per request, miss %ld us per request\n", 50, REVERSE_COA_IDENTIFIERS, hit / 1000, miss / 1000);
        for (i = 0; i < 50; i++) {
            free(many[i]->conf->name);
            freeclient(many[i]);
        }
    }

    /* an unroutable NAS-IP-Address is no key, so the NAS-IPv6-Address beside it decides */
    {
        static const uint8_t ula[16] = {0xfd, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x21};
        struct client *a1 = newclienttype(RAD_TLS, "a1", NULL, literalrealm, "192.0.2.93");
        struct client *a2 = newclienttype(RAD_TLS, "a2", NULL, literalrealm, "192.0.2.94");
        struct radmsg *msg;
        struct request *rq;

        msg = carried(RAD_Access_Request, 210, "1example.com", NULL, NULL, 0, NULL);
        radmsg_add(msg, maketlv(RAD_Attr_NAS_IPv6_Address, 16, (void *)ula), 0);
        learn_reverse_coa_identifiers(a2, msg);
        radmsg_free(msg);
        msg = carried(RAD_CoA_Request, 211, "1example.com", NULL, NULL, 0, "127.0.0.1");
        radmsg_add(msg, maketlv(RAD_Attr_NAS_IPv6_Address, 16, (void *)ula), 0);
        test_eq(0, dispatch(server, msg), "a coa with a loopback nas-ip-address and a routable nas-ipv6-address");
        rq = queued(a2);
        test_ok(rq && !queued(a1), "it goes to the connection that carried the nas-ipv6-address");
        answered(rq);
        /* the v4-mapped arm: a loopback NAS-IP-Address beside a v4-mapped routable address
           the connection carried; the mapped address is the key */
        {
            static const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 77};

            msg = carried(RAD_Access_Request, 212, "1example.com", NULL, NULL, 0, "10.0.0.77");
            learn_reverse_coa_identifiers(a2, msg);
            radmsg_free(msg);
            msg = carried(RAD_CoA_Request, 213, "1example.com", NULL, NULL, 0, "127.0.0.1");
            radmsg_add(msg, maketlv(RAD_Attr_NAS_IPv6_Address, 16, (void *)mapped), 0);
            test_eq(0, dispatch(server, msg), "a coa with a loopback nas-ip-address and a v4-mapped routable one");
            rq = queued(a2);
            test_ok(rq && !queued(a1), "it goes to the connection that carried the v4 address");
            answered(rq);
        }
        freeclient(a1);
        freeclient(a2);
    }

    /* a status-server through radsrv(): answered, and nothing learned on a proxy block or a fleet block */
    {
        struct client *sc[2];
        struct radmsg *msg;
        struct request *rq, *reply;
        struct in_addr a;
        uint8_t zero[16] = {0}, *buf = NULL;
        int len, i;

        sc[0] = newclienttype(RAD_TLS, "sp", NULL, literalrealm, "192.0.2.99");
        sc[1] = newclienttype(RAD_TLS, "sf", "/^store-/", literalrealm, "192.0.2.100");
        inet_pton(AF_INET, "10.0.0.9", &a);
        for (i = 0; i < 2; i++) {
            msg = radmsg_init(RAD_Status_Server, 9, NULL);
            radmsg_add(msg, maketlv(RAD_Attr_NAS_Identifier, 7, (void *)"store-9"), 0);
            radmsg_add(msg, maketlv(RAD_Attr_NAS_IP_Address, 4, &a), 0);
            radmsg_add(msg, maketlv(RAD_Attr_Message_Authenticator, 16, zero), 0);
            len = radmsg2buf(msg, secret, secretlen, &buf);
            radmsg_free(msg);
            rq = newrequest();
            rq->from = sc[i];
            rq->buf = buf;
            rq->buflen = len;
            radsrv(rq);
            reply = queued(sc[i]);
            test_ok(reply && reply->replybuf && reply->replybuf[0] == RAD_Access_Accept, "status-server answered with an access-accept");
            test_ok(!remembered(sc[i]) && !sc[i]->nas_identifier_seen_len && !sc[i]->nas_addr_seen_set && !sc[i]->last_request,
                    "status-server: nothing learned, nothing refreshed");
            freerq(reply);
            removeclientrqs(sc[i]);
        }
        freeclient(sc[0]);
        freeclient(sc[1]);
    }

    /* a response that fails validation through radsrv(): dropped without closing the connection,
       and the request stays in flight for the right one; a malformed one still closes it */
    {
        struct client *c = newclienttype(RAD_TLS, "bad", "nas-bad", literalrealm, "192.0.2.101");
        uint8_t pkt[26], auth[16];
        struct request *sent, *rq;
        int id, len, i;

        test_eq(0, dispatch(server, request(RAD_CoA_Request, 120, "1example.com", "nas-bad")), "sent to the nas");
        sent = queued(c);
        id = sent ? sent->newid : 0;
        memcpy(auth, c->reverse_coa_rqs[id].sentauth, 16);
        sentcount = 0;
        for (i = 0; i < 3; i++) {
            len = coaack(pkt, id, 1, auth);
            if (i == 0)
                pkt[4] ^= 0xff; /* the authenticator */
            if (i == 1)
                pkt[21] = 1; /* the length of the attribute */
            rq = newrequest();
            rq->from = c;
            rq->buf = malloc(len);
            memcpy(rq->buf, pkt, len);
            rq->buflen = len;
            if (i == 0) {
                test_eq(1, radsrv(rq), "wrong response authenticator: the connection stays");
                test_ok(!sentcount && c->reverse_coa_pending == 1, "nothing relayed, the request still in flight");
            } else if (i == 1) {
                test_eq(0, radsrv(rq), "malformed response: the connection is closed");
            } else {
                test_eq(1, radsrv(rq), "the right response after that");
                test_ok(sentcount == 1 && !c->reverse_coa_pending, "is relayed");
            }
        }
        if (sent)
            freerq(sent);
        freeclient(c);
    }

    freeclient(proxy);
    freeclient(nas);
    freeserver(server);
    free(sentbuf);

    printf("1..%d\n", numtests);
    return 0;
}
