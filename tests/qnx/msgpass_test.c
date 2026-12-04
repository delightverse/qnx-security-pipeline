/*
 * QNX message-passing self-test.
 *
 * A server thread receives on a channel; the main thread connects as a client and
 * sends ROUNDS messages, checking every reply. This exercises the microkernel's
 * core IPC path (ChannelCreate, ConnectAttach, MsgSend, MsgReceive, MsgReply).
 *
 * Output follows TAP (Test Anything Protocol). Exit status 0 means every check passed.
 * Timings under QEMU emulation are informational only.
 */
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/neutrino.h>
#include <sys/netmgr.h>

#define ROUNDS 1000
#define MSG_LEN 32

static int g_chid = -1;
static volatile int g_server_error = 0;

static void *server(void *arg)
{
    (void)arg;
    for (int i = 0; i < ROUNDS; i++) {
        char buf[MSG_LEN];
        rcvid_t rcvid = MsgReceive(g_chid, buf, sizeof buf, NULL);
        if (rcvid <= 0) {
            g_server_error = errno;
            return NULL;
        }
        /* Reply with the message reversed so the client can verify the round trip. */
        char out[MSG_LEN];
        for (size_t k = 0; k < MSG_LEN; k++) {
            out[k] = buf[MSG_LEN - 1 - k];
        }
        if (MsgReply(rcvid, EOK, out, sizeof out) == -1) {
            g_server_error = errno;
            return NULL;
        }
    }
    return NULL;
}

static int fail(const char *what)
{
    printf("not ok - %s: %s\n", what, strerror(errno));
    return EXIT_FAILURE;
}

int main(void)
{
    printf("1..3\n");

    g_chid = ChannelCreate(0);
    if (g_chid == -1) {
        return fail("ChannelCreate");
    }
    printf("ok 1 - channel created (chid %d)\n", g_chid);

    pthread_t tid;
    int rc = pthread_create(&tid, NULL, server, NULL);
    if (rc != 0) {
        errno = rc;
        return fail("pthread_create");
    }

    int coid = ConnectAttach(ND_LOCAL_NODE, 0, g_chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) {
        return fail("ConnectAttach");
    }
    printf("ok 2 - connected to own channel (coid %d)\n", coid);

    struct timespec t0;
    struct timespec t1;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) == -1) {
        return fail("clock_gettime");
    }
    for (int i = 0; i < ROUNDS; i++) {
        char msg[MSG_LEN];
        char reply[MSG_LEN];
        for (size_t k = 0; k < MSG_LEN; k++) {
            msg[k] = (char)('A' + (int)((k + (size_t)i) % 26u));
        }
        if (MsgSend(coid, msg, sizeof msg, reply, sizeof reply) == -1) {
            return fail("MsgSend");
        }
        for (size_t k = 0; k < MSG_LEN; k++) {
            if (reply[k] != msg[MSG_LEN - 1 - k]) {
                printf("not ok 3 - reply %d corrupted at byte %zu\n", i, k);
                return EXIT_FAILURE;
            }
        }
    }
    if (clock_gettime(CLOCK_MONOTONIC, &t1) == -1) {
        return fail("clock_gettime");
    }

    rc = pthread_join(tid, NULL);
    if (rc != 0 || g_server_error != 0) {
        errno = (rc != 0) ? rc : g_server_error;
        return fail("server thread");
    }

    int64_t ns = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000000000 + (int64_t)(t1.tv_nsec - t0.tv_nsec);
    printf("ok 3 - %d message round trips verified (mean %" PRId64 " ns)\n", ROUNDS, ns / ROUNDS);

    if (ConnectDetach(coid) == -1 || ChannelDestroy(g_chid) == -1) {
        return fail("cleanup");
    }
    return EXIT_SUCCESS;
}
