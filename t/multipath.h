#ifndef multipath_test_h
#define multipath_test_h

typedef struct st_test_multipath_aead_t {
    ptls_aead_context_t super;
    uint8_t iv[PTLS_MAX_IV_SIZE];
} test_multipath_aead_t;

static void test_multipath_aead_get_iv(ptls_aead_context_t *_ctx, void *iv)
{
    test_multipath_aead_t *ctx = (void *)_ctx;
    memcpy(iv, ctx->iv, ctx->super.algo->iv_size);
}

static void test_multipath_aead_set_iv(ptls_aead_context_t *_ctx, const void *iv)
{
    test_multipath_aead_t *ctx = (void *)_ctx;
    memcpy(ctx->iv, iv, ctx->super.algo->iv_size);
}

static void test_multipath_nonce(void)
{
    ptls_aead_algorithm_t short_algo = {.iv_size = 11}, minimum_algo = {.iv_size = 12}, long_algo = {.iv_size = PTLS_MAX_IV_SIZE};
    ptls_cipher_suite_t short_cipher = {.aead = &short_algo}, minimum_cipher = {.aead = &minimum_algo},
                        long_cipher = {.aead = &long_algo};
    ok(!is_multipath_cipher_compatible(&short_cipher));
    ok(is_multipath_cipher_compatible(&minimum_cipher));
    ok(is_multipath_cipher_compatible(&long_cipher));

    test_multipath_aead_t ctx = {
        .super = {.algo = &long_algo, .do_get_iv = test_multipath_aead_get_iv, .do_set_iv = test_multipath_aead_set_iv}};
    memset(ctx.iv, 0x5a, sizeof(ctx.iv));
    xor_path_id_iv(&ctx.super, 0x01020304);
    size_t off = sizeof(ctx.iv) - 12;
    for (size_t i = 0; i < off; ++i)
        ok(ctx.iv[i] == 0x5a);
    ok(ctx.iv[off] == (uint8_t)(0x5a ^ 1));
    ok(ctx.iv[off + 1] == (uint8_t)(0x5a ^ 2));
    ok(ctx.iv[off + 2] == (uint8_t)(0x5a ^ 3));
    ok(ctx.iv[off + 3] == (uint8_t)(0x5a ^ 4));
    for (size_t i = off + 4; i < sizeof(ctx.iv); ++i)
        ok(ctx.iv[i] == 0x5a);
    xor_path_id_iv(&ctx.super, 0x01020304);
    for (size_t i = 0; i < sizeof(ctx.iv); ++i)
        ok(ctx.iv[i] == 0x5a);
}

static struct sockaddr_in loopback_addr(uint16_t port)
{
    return (struct sockaddr_in){.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
}

static void deliver_multipath_datagrams(quicly_conn_t *dst, struct sockaddr *dest_sa, struct sockaddr *src_sa,
                                        struct iovec *datagrams, size_t num_datagrams)
{
    quicly_decoded_packet_t decoded[32];
    size_t num_packets = decode_packets(decoded, datagrams, num_datagrams);
    for (size_t i = 0; i < num_packets; ++i)
        ok(quicly_receive(dst, dest_sa, src_sa, decoded + i) == 0);
}

static size_t transmit_multipath_with_loss(quicly_conn_t *src, quicly_conn_t *dst, int drop_src_port)
{
    return do_transmit(src, dst, 0, 1, drop_src_port);
}

static size_t transmit_multipath(quicly_conn_t *src, quicly_conn_t *dst)
{
    return do_transmit(src, dst, 0, 1, -1);
}

static void multipath_round(quicly_conn_t *client, quicly_conn_t *server, int client_drop_port, int server_drop_port)
{
    ++quic_now;
    transmit_multipath_with_loss(client, server, client_drop_port);
    transmit_multipath_with_loss(server, client, server_drop_port);
}

static void multipath_run(quicly_conn_t *client, quicly_conn_t *server, size_t rounds, int client_drop_port, int server_drop_port)
{
    for (size_t i = 0; i < rounds; ++i)
        multipath_round(client, server, client_drop_port, server_drop_port);
}

static void open_multipath_test_path(quicly_conn_t *client)
{
    struct sockaddr_in remote = loopback_addr(10000), local = loopback_addr(20000);
    ok(quicly_open_path(client, (struct sockaddr *)&remote, (struct sockaddr *)&local) == 0);
}

static quicly_cid_encryptor_t *new_test_mp_encryptor(void)
{
    static const char key[] = "0123456789abcdef";
    return quicly_new_default_cid_encryptor(&ptls_openssl_quiclb, &ptls_openssl_aes128ecb, &ptls_openssl_sha256,
                                            ptls_iovec_init(key, sizeof(key) - 1));
}

static quicly_context_t setup_multipath_regression_peers_limit(quicly_conn_t **client, quicly_conn_t **server,
                                                               int disable_migration, uint64_t max_path_id)
{
    quicly_context_t saved = quic_ctx;
    quic_ctx.transport_params.initial_max_path_id = max_path_id;
    quic_ctx.transport_params.disable_active_migration = disable_migration;
    quic_ctx.cid_encryptor = new_test_mp_encryptor();
    test_setup_connected_peers(client, server);
    get_path(*client, 0)->address.local = get_path(*client, 0)->address.remote = fake_address;
    get_path(*server, 0)->address.local = get_path(*server, 0)->address.remote = fake_address;
    return saved;
}

static quicly_context_t setup_multipath_regression_peers(quicly_conn_t **client, quicly_conn_t **server, int disable_migration)
{
    return setup_multipath_regression_peers_limit(client, server, disable_migration, 4);
}

static void free_multipath_regression_peers(quicly_conn_t *client, quicly_conn_t *server, quicly_context_t saved)
{
    quicly_free(client);
    quicly_free(server);
    quicly_free_default_cid_encryptor(quic_ctx.cid_encryptor);
    quic_ctx = saved;
}

static void setup_asymmetric_peers(quicly_conn_t **client, quicly_conn_t **server, quicly_context_t *client_ctx,
                                   quicly_context_t *server_ctx, int client_cid, int server_cid)
{
    quicly_address_t dest, src;
    struct iovec dgrams[8];
    uint8_t buf[PTLS_ELEMENTSOF(dgrams) * 1500];
    quicly_decoded_packet_t decoded[PTLS_ELEMENTSOF(dgrams) * 4];
    size_t count = PTLS_ELEMENTSOF(dgrams);

    ok(quicly_connect(client, client_ctx, "example.com", &fake_address.sa, NULL, client_cid ? new_master_id() : NULL,
                      ptls_iovec_init(NULL, 0), NULL, NULL, NULL) == 0);
    ok(quicly_send(*client, &dest, &src, dgrams, &count, buf, sizeof(buf)) == 0 && count == 1);
    ok(decode_packets(decoded, dgrams, 1) == 1);
    ok(quicly_accept(server, server_ctx, NULL, &fake_address.sa, decoded, NULL, server_cid ? new_master_id() : NULL, NULL, NULL) ==
       0);
    if (quicly_get_state(*server) == QUICLY_STATE_CONNECTED) {
        ok(transmit(*server, *client) > 0);
        exchange_until_idle(*client, *server);
        get_path(*client, 0)->address.local = get_path(*client, 0)->address.remote = fake_address;
        get_path(*server, 0)->address.local = get_path(*server, 0)->address.remote = fake_address;
    }
}

static void build_raw_1rtt_frame_packet(quicly_conn_t *src, size_t send_path, const void *frame_bytes, size_t frame_len,
                                        struct iovec *datagram, void *buf, size_t bufsize)
{
    quicly_send_context_t s;

    test_setup_send_context(src, &s, datagram, buf, bufsize);
    s.path_index = send_path;
    if (get_path(src, send_path)->dcid == UINT64_MAX)
        ok(setup_path_dcid(src, send_path));
    s.dcid = get_dcid(src, send_path);
    ok(do_allocate_frame(src, &s, frame_len, ALLOCATE_FRAME_TYPE_ACK_ELICITING) == 0);
    memcpy(s.dst, frame_bytes, frame_len);
    s.dst += frame_len;
    ok(commit_send_packet(src, &s, 0) == 0);
    if (get_path(src, send_path) == get_path(src, send_path)->path_space->addrs[0])
        update_send_alarm(src, scheduler_can_send(src), get_path(src, send_path)->path_space);
    unlock_now(src);
}

static quicly_error_t send_raw_1rtt_frame(quicly_conn_t *src, quicly_conn_t *dst, size_t send_path, struct sockaddr *dest_sa,
                                          struct sockaddr *src_sa, const void *frame_bytes, size_t frame_len)
{
    struct iovec datagram;
    uint8_t buf[1500];
    quicly_decoded_packet_t decoded;

    build_raw_1rtt_frame_packet(src, send_path, frame_bytes, frame_len, &datagram, buf, sizeof(buf));
    ok(decode_packets(&decoded, &datagram, 1) == 1);
    return quicly_receive(dst, dest_sa, src_sa, &decoded);
}

static size_t multipath_received_length(quicly_conn_t *conn, quicly_stream_id_t stream_id)
{
    quicly_stream_t *stream = quicly_get_stream(conn, stream_id);
    return stream != NULL ? quicly_streambuf_ingress_get(stream).len : 0;
}

static size_t test_rr_next_path_index;

static quicly_error_t test_round_robin_path_scheduler_do_send(quicly_path_scheduler_t *sched, quicly_conn_t *conn,
                                                              quicly_send_context_t *s)
{
    (void)sched;
    if (!quicly_is_multipath(conn))
        return quicly_send_on_path(conn, s, 0, NULL);

    unsigned preferred_rank = UINT_MAX;
    for (size_t i = 0; i < QUICLY_MAX_PATHS; ++i) {
        quicly_path_stats_t st;
        if (quicly_is_path_available(conn, i) && quicly_get_path_stats(conn, i, &st) == 0 && !st.probe_only) {
            unsigned rank = (st.pto_count >= 2 ? (unsigned)st.pto_count * 2 : 0) + st.peer_is_backup;
            if (rank < preferred_rank)
                preferred_rank = rank;
        }
    }
    for (size_t i = 0; i < QUICLY_MAX_PATHS; ++i) {
        size_t index = (test_rr_next_path_index + i) % QUICLY_MAX_PATHS;
        quicly_path_stats_t st;
        if (!quicly_is_path_available(conn, index) || quicly_get_path_stats(conn, index, &st) != 0)
            continue;
        unsigned rank = (st.pto_count >= 2 ? (unsigned)st.pto_count * 2 : 0) + st.peer_is_backup;
        if (rank != preferred_rank)
            continue;
        size_t sent = 0;
        quicly_error_t ret = quicly_send_on_path(conn, s, index, &sent);
        if (ret != 0)
            return ret;
        if (sent != 0) {
            test_rr_next_path_index = (index + 1) % QUICLY_MAX_PATHS;
            return 0;
        }
    }
    return 0;
}

static quicly_path_scheduler_t test_round_robin_path_scheduler = {test_round_robin_path_scheduler_do_send};

static quicly_context_t setup_multipath_scheduling_peers(quicly_conn_t **client, quicly_conn_t **server,
                                                         quicly_path_scheduler_t *scheduler)
{
    quicly_context_t saved = setup_multipath_regression_peers(client, server, 0);
    quic_ctx.path_scheduler = scheduler;
    open_multipath_test_path(*client);
    multipath_run(*client, *server, 100, -1, -1);
    ok(quicly_is_path_available(*client, 1));
    ok(quicly_set_path_status(*server, 1, 1) == 0);
    multipath_run(*server, *client, 100, -1, -1);
    ok((*client)->path_spaces[1]->is_backup);
    return saved;
}

static void deliver_multipath_cid(quicly_conn_t *src, quicly_conn_t *dst, size_t send_path, uint32_t path_id, uint64_t sequence,
                                  int legacy, const uint8_t token[16])
{
    uint8_t frame[64], *p = frame, cid[8];
    memset(cid, 0xab, sizeof(cid));
    cid[0] = (uint8_t)path_id;
    cid[1] = (uint8_t)sequence;
    if (!legacy) {
        p = quicly_encodev(p, QUICLY_FRAME_TYPE_PATH_NEW_CONNECTION_ID);
        p = quicly_encodev(p, path_id);
    }
    uint8_t *start = p;
    p = quicly_encode_new_connection_id_frame(start, sequence, 0, cid, sizeof(cid), token);
    if (!legacy) {
        memmove(start, start + 1, p - start - 1);
        --p;
    }
    ok(send_raw_1rtt_frame(src, dst, send_path, NULL, &fake_address.sa, frame, (size_t)(p - frame)) == 0);
}

static void multipath_progress_deliver_response(quicly_conn_t *conn, size_t index, const uint8_t *data)
{
    struct st_quicly_handle_payload_state_t state = {
        .path_index = index, .src = data, .end = data + QUICLY_PATH_CHALLENGE_DATA_LEN};
    ok(handle_path_response_frame(conn, &state) == 0);
}

/* lifecycle traversal preserves epoch isolation, PTO credit, and late-ACK state */
static unsigned path_sentmap_callbacks;
static quicly_error_t path_sentmap_error;

static quicly_error_t path_sentmap_on_update(quicly_sentmap_t *map, const quicly_sent_packet_t *packet, int acked,
                                             quicly_sent_t *sent)
{
    (void)map;
    (void)acked;
    (void)sent;
    path_sentmap_callbacks |= 1u << packet->packet_number;
    return path_sentmap_error;
}

static void test_path_sentmap(void)
{
    quicly_conn_t conn = {.super = {.state = QUICLY_STATE_CONNECTED}, .stash = {.now = 1}};
    quicly_path_space_t ps = {.recovery = &(quicly_path_recovery_t){0}};
    quicly_loss_init(&ps.recovery->loss, &quic_ctx.egress[0].loss, 100, &conn.super.remote.transport_params.max_ack_delay,
                     &conn.super.remote.transport_params.ack_delay_exponent);
    path_sentmap_callbacks = 0;
    path_sentmap_error = 0;
    for (uint64_t pn = 0; pn < 4; ++pn) {
        ok(quicly_sentmap_prepare(&ps.recovery->loss.sentmap, pn, 1, pn == 0 ? QUICLY_EPOCH_INITIAL : QUICLY_EPOCH_1RTT) == 0);
        ok(quicly_sentmap_allocate(&ps.recovery->loss.sentmap, path_sentmap_on_update) != NULL);
        quicly_sentmap_commit(&ps.recovery->loss.sentmap, 100, 0);
    }
    size_t budget = 100;
    ok(mark_frames_on_pto(&conn, &ps, QUICLY_EPOCH_1RTT, &budget) == 0 && budget == 0 && path_sentmap_callbacks == 2);
    ok(ps.recovery->loss.sentmap.bytes_in_flight == 400 && ps.recovery->loss.sentmap.num_packets == 4);
    path_sentmap_callbacks = 0;
    budget = 150;
    ok(mark_frames_on_pto(&conn, &ps, QUICLY_EPOCH_1RTT, &budget) == 0 && budget == 0 && path_sentmap_callbacks == 12);
    path_sentmap_callbacks = 0;
    budget = 100;
    ok(mark_frames_on_pto(&conn, &ps, QUICLY_EPOCH_1RTT, &budget) == 0 && budget == 100 && path_sentmap_callbacks == 0);
    ok(update_path_sentmap(&conn, &ps, QUICLY_SENTMAP_EVENT_EXPIRED, 1u << QUICLY_EPOCH_1RTT, NULL, 0) == 0);
    ok(ps.recovery->loss.sentmap.num_packets == 1 && ps.recovery->loss.sentmap.bytes_in_flight == 100);
    ok(update_path_sentmap(&conn, &ps, QUICLY_SENTMAP_EVENT_LOST, ~0u, NULL, 0) == 0 && path_sentmap_callbacks == 1);
    ok(ps.recovery->loss.sentmap.num_packets == 1 && ps.recovery->loss.sentmap.bytes_in_flight == 0);
    ok(update_path_sentmap(&conn, &ps, QUICLY_SENTMAP_EVENT_EXPIRED, ~0u, NULL, 0) == 0 &&
       ps.recovery->loss.sentmap.num_packets == 0);
    ok(quicly_sentmap_prepare(&ps.recovery->loss.sentmap, 4, 1, QUICLY_EPOCH_1RTT) == 0);
    ok(quicly_sentmap_allocate(&ps.recovery->loss.sentmap, path_sentmap_on_update) != NULL);
    quicly_sentmap_commit(&ps.recovery->loss.sentmap, 0, 0);
    conn.super.state = QUICLY_STATE_CLOSING;
    conn.stash.now = 100000;
    path_sentmap_callbacks = 0;
    path_sentmap_error = PTLS_ERROR_NO_MEMORY;
    ok(update_path_sentmap(&conn, &ps, QUICLY_SENTMAP_EVENT_LOST, ~0u, NULL, 1) == PTLS_ERROR_NO_MEMORY);
    ok(path_sentmap_callbacks == 16);
    quicly_loss_dispose(&ps.recovery->loss);
    path_sentmap_error = 0;
}

static void zero_length_encrypt_cid(struct st_quicly_cid_encryptor_t *self, quicly_cid_t *encrypted, void *stateless_reset_token,
                                    const quicly_cid_plaintext_t *plaintext)
{
    (void)self;
    (void)plaintext;
    encrypted->len = 0;
    if (stateless_reset_token != NULL)
        memset(stateless_reset_token, 0, QUICLY_STATELESS_RESET_TOKEN_LEN);
}

static size_t zero_length_decrypt_cid(struct st_quicly_cid_encryptor_t *self, quicly_cid_plaintext_t *plaintext,
                                      const void *encrypted, size_t len)
{
    (void)self;
    (void)encrypted;
    if (len != 0)
        return SIZE_MAX;
    *plaintext = (quicly_cid_plaintext_t){0};
    return 0;
}

static int zero_length_generate_srt(struct st_quicly_cid_encryptor_t *self, void *token, const void *cid)
{
    (void)self;
    (void)cid;
    memset(token, 0, QUICLY_STATELESS_RESET_TOKEN_LEN);
    return 0;
}

static quicly_cid_encryptor_t zero_length_cid_encryptor = {zero_length_encrypt_cid, zero_length_decrypt_cid,
                                                           zero_length_generate_srt};

static ptls_iovec_t test_mp_ticket;

static int test_mp_encrypt_ticket_cb(ptls_encrypt_ticket_t *self, ptls_t *tls, int is_encrypt, ptls_buffer_t *dst, ptls_iovec_t src)
{
    int ret;
    (void)self;
    (void)tls;
    (void)is_encrypt;
    ptls_buffer_pushv(dst, src.base, src.len);
    ret = 0;
Exit:
    return ret;
}

static int test_mp_save_ticket_cb(ptls_save_ticket_t *self, ptls_t *tls, ptls_iovec_t input,
                                  const ptls_save_ticket_properties_t *props)
{
    (void)self;
    (void)tls;
    (void)props;
    free(test_mp_ticket.base);
    test_mp_ticket.base = malloc(input.len);
    assert(test_mp_ticket.base != NULL);
    memcpy(test_mp_ticket.base, input.base, input.len);
    test_mp_ticket.len = input.len;
    return 0;
}

static int backup_only_can_send_data(struct st_quicly_path_scheduler_t *sched, quicly_conn_t *conn, size_t path_index)
{
    (void)sched;
    return path_index == 1 && quicly_is_path_available(conn, path_index);
}

static void test_multipath_negotiation(void)
{
    int64_t saved_now = quic_now;
    quicly_context_t saved = quic_ctx;

    /* unnegotiated multipath frames trigger PROTOCOL_VIOLATION */
    uint64_t bad_frames[] = {QUICLY_FRAME_TYPE_PATH_ABANDON, QUICLY_FRAME_TYPE_PATH_STATUS_AVAILABLE};
    for (size_t i = 0; i < PTLS_ELEMENTSOF(bad_frames); ++i) {
        quicly_conn_t *client, *server;
        quicly_context_t s = setup_multipath_regression_peers_limit(&client, &server, 0, 0);
        uint8_t fb[16], *p = fb;
        p = quicly_encodev(p, bad_frames[i]);
        p = quicly_encodev(p, 1);
        p = quicly_encodev(p, 0);
        ok(send_raw_1rtt_frame(client, server, 0, NULL, &fake_address.sa, fb, (size_t)(p - fb)) == 0);
        ok(quicly_get_state(server) == QUICLY_STATE_CLOSING);
        uint64_t ft;
        const char *reason;
        int is_remote;
        ok(quicly_get_close_reason(server, &ft, &reason, &is_remote) == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);
        free_multipath_regression_peers(client, server, s);
    }

    /* PATH_ACK checks local.max_path_id; remote CID validation; key-update delay & corrupt key-phase handling */
    {
        quicly_conn_t *client, *server;
        quicly_context_t s = setup_multipath_regression_peers(&client, &server, 0);
        uint8_t ack_fb[16], *p = ack_fb;
        p = quicly_encodev(p, 2);
        p = quicly_encodev(p, 0);
        p = quicly_encodev(p, 0);
        p = quicly_encodev(p, 0);
        p = quicly_encodev(p, 0);
        server->super.local.max_path_id = 1;
        struct st_quicly_handle_payload_state_t st = {.src = ack_fb, .end = p, .frame_type = QUICLY_FRAME_TYPE_PATH_ACK};
        ok(handle_path_ack_frame(server, &st) == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);
        server->super.local.max_path_id = 4;
        server->super.remote.max_path_id = 1;
        st.src = ack_fb;
        ok(handle_path_ack_frame(server, &st) == 0);

        uint8_t cid_len = client->path_spaces[0]->remote_cid_set.cids[0].cid.len;
        client->path_spaces[0]->remote_cid_set.cids[0].cid.len = 0;
        ok(apply_remote_transport_params(client) == QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);
        client->path_spaces[0]->remote_cid_set.cids[0].cid.len = cid_len;

        /* key-update delay across multipath retention window */
        uint64_t kp = client->application->cipher.egress.key_phase;
        client->application->cipher.egress.key_update_pn.next = client->application->cipher.egress.packets_sent;
        client->application->cipher.egress.key_update_pn.next_at = quic_now + 1;
        uint8_t ping = QUICLY_FRAME_TYPE_PING;
        ok(send_raw_1rtt_frame(client, server, 0, NULL, &fake_address.sa, &ping, 1) == 0);
        ok(client->application->cipher.egress.key_phase == kp);
        quic_now = client->application->cipher.egress.key_update_pn.next_at;
        ok(send_raw_1rtt_frame(client, server, 0, NULL, &fake_address.sa, &ping, 1) == 0);
        ok(client->application->cipher.egress.key_phase == kp + 1);
        free_multipath_regression_peers(client, server, s);
    }

    /* zero-length CID client suppresses multipath TP; server still rejects malformed 0-len CID + multipath TP; draft-29 fallback */
    {
        quicly_context_t c_ctx = quic_ctx, s_ctx = quic_ctx;
        c_ctx.transport_params.enable_multipath = s_ctx.transport_params.enable_multipath = 1;
        c_ctx.transport_params.initial_max_path_id = s_ctx.transport_params.initial_max_path_id = 4;
        quic_ctx.cid_encryptor = NULL;
        c_ctx.cid_encryptor = s_ctx.cid_encryptor = &zero_length_cid_encryptor;
        quicly_conn_t *client, *server;
        setup_asymmetric_peers(&client, &server, &c_ctx, &s_ctx, 1, 1);
        ok(quicly_get_state(client) == QUICLY_STATE_CONNECTED && quicly_get_state(server) == QUICLY_STATE_CONNECTED);
        ok(!quicly_is_multipath(client) && !quicly_is_multipath(server) &&
           !server->super.remote.transport_params.enable_multipath && client->super.local.max_path_id == 0);
        /* server rejects a malformed peer ClientHello carrying both 0-length SCID and initial_max_path_id */
        quicly_cid_t empty_scid = {0};
        quicly_transport_parameters_t bad_tp = c_ctx.transport_params;
        ptls_buffer_t bad_tp_buf;
        ptls_buffer_init(&bad_tp_buf, "", 0);
        ok(quicly_encode_transport_parameter_list(&bad_tp_buf, &bad_tp, NULL, &empty_scid, NULL, NULL, 0) == 0);
        ptls_raw_extension_t slots[2] = {
            {get_transport_parameters_extension_id(server->super.version), {bad_tp_buf.base, bad_tp_buf.off}}, {UINT16_MAX}};
        ok(expand_handshake_result(server_collected_extensions(server->crypto.tls, &server->crypto.handshake_properties, slots)) ==
           QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);
        ptls_buffer_dispose(&bad_tp_buf);
        quicly_free(client);
        quicly_free(server);
        quic_ctx = saved;

        quic_ctx.initial_version = QUICLY_PROTOCOL_VERSION_DRAFT29;
        quic_ctx.transport_params.enable_multipath = 1;
        quicly_context_t s = setup_multipath_regression_peers(&client, &server, 0);
        ok(!quicly_is_multipath(client) && !quicly_is_multipath(server));
        free_multipath_regression_peers(client, server, s);
        quic_ctx = saved;

        quicly_cid_encryptor_t *mp_enc = new_test_mp_encryptor();
        for (int mp_client = 0; mp_client < 2; ++mp_client) {
            c_ctx = quic_ctx;
            s_ctx = quic_ctx;
            quicly_context_t *mp = mp_client ? &c_ctx : &s_ctx;
            mp->cid_encryptor = mp_enc;
            mp->transport_params.enable_multipath = 1;
            mp->transport_params.initial_max_path_id = 4;
            setup_asymmetric_peers(&client, &server, &c_ctx, &s_ctx, mp_client, !mp_client);
            ok(quicly_get_state(client) == QUICLY_STATE_CONNECTED && quicly_get_state(server) == QUICLY_STATE_CONNECTED);
            ok(!quicly_is_multipath(client) && !quicly_is_multipath(server));
            if (!mp_client)
                ok(!client->super.remote.transport_params.enable_multipath);
            ok(client->local_cid_path_map == NULL && server->local_cid_path_map == NULL);
            /* single-path fallback preserves negotiated mode across ctx edits and honors can_send_data during validation */
            c_ctx.transport_params.enable_multipath = 1;
            c_ctx.transport_params.initial_max_path_id = 4;
            ok(!quicly_is_multipath(client) && !quicly_is_multipath(server));
            quicly_path_scheduler_t deny_sched = quicly_default_path_scheduler;
            deny_sched.can_send_data = backup_only_can_send_data; /* returns 0 for path_index == 0 */
            quicly_context_t *orig_cctx = client->super.ctx, dctx = *orig_cctx;
            dctx.path_scheduler = &deny_sched;
            dctx.receive_datagram_frame = &receive_datagram_frame;
            client->super.ctx = &dctx;
            client->super.remote.transport_params.max_datagram_frame_size = 200;
            client->egress.pending_flows = 0;
            client->path_spaces[0]->recovery->pn_space->send_ack_at = INT64_MAX;
            client->path_spaces[0]->recovery->loss.alarm_at = INT64_MAX;
            quicly_stream_t *sp_stream;
            ok(quicly_open_stream(client, &sp_stream, 0) == 0 && quicly_streambuf_egress_write(sp_stream, "sp", 2) == 0);
            uint8_t sp_dg_bytes[8] = {0x11};
            ptls_iovec_t sp_dg = ptls_iovec_init(sp_dg_bytes, sizeof(sp_dg_bytes));
            quicly_send_datagram_frames(client, &sp_dg, 1);
            ok(quicly_get_first_timeout(client) > quic_now);
            quicly_address_t sp_dst, sp_src;
            struct iovec sp_iov;
            uint8_t sp_buf[1500];
            size_t sp_cnt = 1;
            ok(quicly_send(client, &sp_dst, &sp_src, &sp_iov, &sp_cnt, sp_buf, sizeof(sp_buf)) == 0 && sp_cnt == 0);
            /* due single-path PATH_RESPONSE sends without leaking STREAM or unbound DATAGRAM frames */
            lock_now(client, 1);
            get_path(client, 0)->path_response.send_ = 1;
            recalc_send_probe_at(client);
            unlock_now(client);
            ok(quicly_get_first_timeout(client) <= quic_now);
            sp_cnt = 1;
            uint64_t sp_streams_before = client->super.stats.num_frames_sent.stream;
            uint64_t sp_dgs_before = client->super.stats.num_frames_sent.datagram;
            ok(quicly_send(client, &sp_dst, &sp_src, &sp_iov, &sp_cnt, sp_buf, sizeof(sp_buf)) == 0 && sp_cnt == 1 &&
               client->super.stats.num_frames_sent.path_response == 1 &&
               client->super.stats.num_frames_sent.stream == sp_streams_before &&
               client->super.stats.num_frames_sent.datagram == sp_dgs_before && client->egress.datagram_frame_payloads.count == 1);
            client->super.ctx = orig_cctx;
            quicly_free(client);
            quicly_free(server);
        }
        /* server defers multipath frames until ClientFinished; 0-RTT budgets long-header DATAGRAMs and avoids flow-blocked spin */
        ptls_encrypt_ticket_t enc_ticket = {test_mp_encrypt_ticket_cb};
        ptls_save_ticket_t save_ticket = {test_mp_save_ticket_cb};
        ptls_context_t c_tls = *quic_ctx.tls, s_tls = *quic_ctx.tls;
        c_tls.save_ticket = &save_ticket;
        s_tls.encrypt_ticket = &enc_ticket;
        s_tls.ticket_lifetime = 86400;
        s_tls.max_early_data_size = UINT32_MAX;
        quic_ctx.cid_encryptor = mp_enc;
        c_ctx = quic_ctx;
        s_ctx = quic_ctx;
        c_ctx.tls = &c_tls;
        s_ctx.tls = &s_tls;
        c_ctx.transport_params.enable_multipath = s_ctx.transport_params.enable_multipath = 1;
        c_ctx.transport_params.initial_max_path_id = s_ctx.transport_params.initial_max_path_id = 3;
        s_ctx.transport_params.max_streams_bidi = 1;
        s_ctx.transport_params.max_data = 16;

        quicly_address_t dst_a, src_a;
        struct iovec dgrams[8];
        uint8_t pbuf[PTLS_ELEMENTSOF(dgrams) * 1500];
        quicly_decoded_packet_t dec_pkts[PTLS_ELEMENTSOF(dgrams) * 4];
        size_t cnt = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_connect(&client, &c_ctx, "example.com", &fake_address.sa, NULL, new_master_id(), ptls_iovec_init(NULL, 0), NULL,
                          NULL, NULL) == 0);
        ok(quicly_send(client, &dst_a, &src_a, dgrams, &cnt, pbuf, sizeof(pbuf)) == 0 && cnt == 1);
        ok(decode_packets(dec_pkts, dgrams, 1) == 1);
        ok(quicly_accept(&server, &s_ctx, NULL, &fake_address.sa, dec_pkts, NULL, new_master_id(), NULL, NULL) == 0);
        ok(!ptls_handshake_is_complete(quicly_get_tls(server)));
        ok(quicly_set_path_status(server, 0, 1) == 0);
        ok(transmit(server, client) > 0);
        /* server's 0.5-RTT flight must not emit multipath frames before ClientFinished */
        ok(!ptls_handshake_is_complete(quicly_get_tls(server)));
        ok(server->super.stats.num_frames_sent.path_new_connection_id == 0 && server->super.stats.num_frames_sent.path_status == 0);
        exchange_until_idle(client, server);
        ok(ptls_handshake_is_complete(quicly_get_tls(server)));
        ok(server->super.stats.num_frames_sent.path_new_connection_id > 0 && server->super.stats.num_frames_sent.path_status == 1);
        /* negotiated multipath connection preserves quicly_is_multipath even if shared ctx TPs are toggled afterward */
        c_ctx.transport_params.enable_multipath = 0;
        c_ctx.transport_params.initial_max_path_id = 0;
        ok(quicly_is_multipath(client));
        c_ctx.transport_params.enable_multipath = 1;
        c_ctx.transport_params.initial_max_path_id = 3;
        ptls_buffer_t rem_tp_buf;
        ptls_buffer_init(&rem_tp_buf, "", 0);
        ok(quicly_encode_transport_parameter_list(&rem_tp_buf, quicly_get_remote_transport_parameters(client), NULL, NULL, NULL,
                                                  NULL, 0) == 0);
        quicly_transport_parameters_t remembered_tp;
        ok(quicly_decode_transport_parameter_list(&remembered_tp, NULL, NULL, NULL, NULL, rem_tp_buf.base,
                                                  rem_tp_buf.base + rem_tp_buf.off) == 0);
        ptls_buffer_dispose(&rem_tp_buf);
        ok(!remembered_tp.enable_multipath);
        quicly_free(client);
        quicly_free(server);
        ok(test_mp_ticket.len > 0);

        /* resumed 0-RTT client avoids flow-blocked spin and 0.5-RTT server uses standard ACK until ClientFinished */
        ptls_handshake_properties_t hs_props = {.client = {.session_ticket = test_mp_ticket}};
        ok(quicly_connect(&client, &c_ctx, "example.com", &fake_address.sa, NULL, new_master_id(), ptls_iovec_init(NULL, 0),
                          &hs_props, &remembered_tp, NULL) == 0);
        ok(client->application != NULL && !client->application->one_rtt_writable &&
           client->application->cipher.egress.key.aead != NULL);
        quicly_stream_t *s0, *s1;
        ok(quicly_open_stream(client, &s0, 0) == 0 &&
           quicly_streambuf_egress_write(s0, "0123456789abcdef0123456789abcdef", 32) == 0);
        ok(quicly_open_stream(client, &s1, 0) == 0);
        cnt = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_send(client, &dst_a, &src_a, dgrams, &cnt, pbuf, sizeof(pbuf)) == 0 && cnt >= 1);
        ok(client->super.stats.num_packets.zero_rtt_sent > 0 && client->super.stats.num_frames_sent.data_blocked == 1 &&
           client->super.stats.num_frames_sent.streams_blocked == 1);
        ok(quicly_get_first_timeout(client) > quic_now);
        size_t spin_cnt = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_send(client, &dst_a, &src_a, dgrams, &spin_cnt, pbuf, sizeof(pbuf)) == 0 && spin_cnt == 0);

        size_t num_dec = decode_packets(dec_pkts, dgrams, cnt);
        ok(num_dec >= 2);
        ok(quicly_accept(&server, &s_ctx, NULL, &fake_address.sa, &dec_pkts[0], NULL, new_master_id(), NULL, NULL) == 0);
        for (size_t k = 1; k < num_dec; ++k)
            ok(quicly_receive(server, NULL, &fake_address.sa, &dec_pkts[k]) == 0);
        ok(transmit(server, client) > 0);
        /* 0.5-RTT server acknowledges 0-RTT with standard ACK rather than PATH_ACK until ClientFinished */
        ok(server->super.stats.num_frames_sent.path_ack == 0 && server->super.stats.num_frames_sent.path_new_connection_id == 0);
        exchange_until_idle(client, server);
        ok(quicly_get_state(client) == QUICLY_STATE_CONNECTED && quicly_get_state(server) == QUICLY_STATE_CONNECTED);
        quicly_free(client);
        quicly_free(server);
        free(test_mp_ticket.base);
        test_mp_ticket = ptls_iovec_init(NULL, 0);
        quicly_free_default_cid_encryptor(mp_enc);
        quic_ctx.cid_encryptor = saved.cid_encryptor;
    }

    quic_ctx = saved;
    quic_now = saved_now;
}

static void rate_test_ack(quicly_conn_t *conn, size_t path_index, uint16_t bytes)
{
    quicly_path_space_t *ps = conn->path_spaces[path_index];
    uint64_t pn = ps->recovery->packet_number++;
    ok(quicly_sentmap_prepare(&ps->recovery->loss.sentmap, pn, quic_now - 1, QUICLY_EPOCH_1RTT) == 0);
    quicly_sentmap_commit(&ps->recovery->loss.sentmap, bytes, 0);
    ps->recovery->last_retransmittable_sent_at = quic_now - 1;
    quicly_ack_frame_t ack = {.largest_acknowledged = pn, .smallest_acknowledged = pn, .ack_block_lengths = {1}};
    struct st_quicly_handle_payload_state_t state = {.epoch = QUICLY_EPOCH_1RTT};
    lock_now(conn, 0);
    ok(process_ack_frame_core(conn, &state, ps->path_id, &ack) == 0);
    ok(process_ack_frame_core(conn, &state, ps->path_id, &ack) == 0);
    unlock_now(conn);
}

static void test_multipath_lazy_recovery(void)
{
    int64_t saved_now = quic_now;
    quicly_conn_t *client, *server;
    quicly_context_t saved = setup_multipath_regression_peers(&client, &server, 0);
    quicly_path_space_t *client_spare = client->path_spaces[1], *server_spare = server->path_spaces[1];
    ok(client_spare != NULL && server_spare != NULL);
    ok(client_spare->recovery == NULL && server_spare->recovery == NULL);
    ok(client_spare->remote_cid_set.cids[0].state == QUICLY_REMOTE_CID_AVAILABLE);
    ok(server_spare->remote_cid_set.cids[0].state == QUICLY_REMOTE_CID_AVAILABLE);
    ok(quicly_set_cc(client, &quicly_cc_type_cubic));
    open_multipath_test_path(client);
    ok(client_spare->recovery != NULL && client_spare->recovery->cc.type == &quicly_cc_type_cubic);
    ok(server_spare->recovery == NULL);

    /* send a valid first 1-RTT packet containing PING without PATH_CHALLENGE */
    struct iovec packet;
    uint8_t buf[1500], invalid[1500], ping = QUICLY_FRAME_TYPE_PING;
    build_raw_1rtt_frame_packet(client, 1, &ping, 1, &packet, buf, sizeof(buf));

    memcpy(invalid, packet.iov_base, packet.iov_len);
    invalid[packet.iov_len - 1] ^= 1;
    struct iovec corrupted = {invalid, packet.iov_len};
    quicly_decoded_packet_t decoded;
    ok(decode_packets(&decoded, &corrupted, 1) == 1);
    ok(quicly_receive(server, &get_path(client, 1)->address.remote.sa, &get_path(client, 1)->address.local.sa, &decoded) ==
       QUICLY_ERROR_PACKET_IGNORED);
    ok(server_spare->recovery == NULL);
    ok(decode_packets(&decoded, &packet, 1) == 1);
    ok(quicly_receive(server, &get_path(client, 1)->address.remote.sa, &get_path(client, 1)->address.local.sa, &decoded) == 0);
    ok(server_spare->recovery != NULL && server_spare->recovery->num_packets.received == 1);
    struct st_quicly_conn_path_t *server_path = get_path(server, 1), *client_path = get_path(client, 1);
    ok(server_path != NULL && !server_path->validated);

    /* peer abandon retains the activated PN space and demultiplexing until the 3-PTO deadline */
    uint8_t abandon[32], *end = quicly_encode_path_abandon_frame(abandon, 1, QUICLY_PATH_ABANDON_ERROR_APPLICATION);
    ok(send_raw_1rtt_frame(client, server, 0, &fake_address.sa, &fake_address.sa, abandon, end - abandon) == 0);
    ok(server_path->abandoned && server_spare->peer_abandon_received);
    quicly_path_recovery_t *recovery = server_spare->recovery;
    int64_t deadline = ceil(server_path->abandoned_at + 3 * quicly_rtt_get_pto(&recovery->loss.rtt,
                                                                               server->super.remote.transport_params.max_ack_delay,
                                                                               recovery->loss.conf->min_pto));
    ok(abandoned_path_expires_at(server, server_path) == deadline);
    ok(send_raw_1rtt_frame(client, server, 1, &client_path->address.remote.sa, &client_path->address.local.sa, &ping, 1) == 0);
    ok(server_spare->recovery == recovery && recovery->num_packets.received == 2);
    quic_now = deadline;
    lock_now(server, 0);
    ok(expire_abandoned_path_state(server, 1) == 0);
    unlock_now(server);
    ok(find_path_space_by_id(server, 1) == NULL);
    ok(send_raw_1rtt_frame(client, server, 1, &client_path->address.remote.sa, &client_path->address.local.sa, &ping, 1) ==
       QUICLY_ERROR_PACKET_IGNORED);

    free_multipath_regression_peers(client, server, saved);
    quic_now = saved_now;
}

static void test_multipath_state_isolation(void)
{
    int64_t saved_now = quic_now;
    quicly_context_t orig = quic_ctx;
    quic_ctx.egress[0].ecn = QUICLY_ECN_MODE_L4S;
    quicly_conn_t *client, *server;
    quicly_context_t saved = setup_multipath_regression_peers(&client, &server, 0);

    /* anti-amplification on path 0 including pre_validation_amplification_limit == 0 */
    server->super.remote.address_validation.validated = 0;
    get_path(server, 0)->bytes_received = 100;
    get_path(server, 0)->bytes_sent = 250;
    ok(calc_amplification_limit_allowance(server, get_path(server, 0)) == 50);
    quic_ctx.pre_validation_amplification_limit = 0;
    ok(calc_amplification_limit_allowance(server, get_path(server, 0)) == 0);
    quic_ctx.pre_validation_amplification_limit = orig.pre_validation_amplification_limit;
    server->super.remote.address_validation.validated = 1;
    get_path(server, 0)->bytes_received = get_path(server, 0)->bytes_sent = 0;

    /* CID starvation schedules PATH_CIDS_BLOCKED(0); out-of-order CID seq 1 selects seq 1 and reports next seq 2 */
    struct sockaddr_in remote = loopback_addr(12345), local = loopback_addr(54321);
    for (size_t p = 1; p < PTLS_ELEMENTSOF(client->path_spaces); ++p)
        if (client->path_spaces[p] != NULL) {
            client->path_spaces[p]->next_expected_cid_seq = 0;
            for (size_t c = 0; c < PTLS_ELEMENTSOF(client->path_spaces[p]->remote_cid_set.cids); ++c) {
                client->path_spaces[p]->remote_cid_set.cids[c].state = QUICLY_REMOTE_CID_UNAVAILABLE;
                client->path_spaces[p]->remote_cid_set.cids[c].cid.len = 0;
            }
        }
    ok(quicly_open_path(client, (struct sockaddr *)&remote, (struct sockaddr *)&local) == QUICLY_ERROR_PACKET_IGNORED);
    ok(client->path_spaces[1]->path_cids_blocked.sender == QUICLY_SENDER_STATE_SEND);
    ok(client->path_spaces[1]->path_cids_blocked.sequence == 0);

    uint8_t cid_bytes[8] = {9, 9, 9, 9, 9, 9, 9, 1}, srt_bytes[16] = {1};
    quicly_new_connection_id_frame_t ncid1 = {
        .sequence = 1, .retire_prior_to = 0, .cid = ptls_iovec_init(cid_bytes, 8), .stateless_reset_token = srt_bytes};
    ok(register_remote_cid(client, client->path_spaces[3], &ncid1) == 0);
    lock_now(client, 0);
    ok(new_path(client, 3, client->path_spaces[3]->path_id, (struct sockaddr *)&remote, (struct sockaddr *)&local) == 0);
    ok(setup_path_dcid(client, 3) && get_path(client, 3)->dcid == 1 && get_dcid(client, 3)->len == 8);
    schedule_path_cids_blocked(client, client->path_spaces[3]);
    ok(client->path_spaces[3]->path_cids_blocked.sequence == 2);
    destroy_path_state(client, 3);
    unlock_now(client);

    /* PATH_STATUS sequence monotonicity, CC switch inheritance, and overdue loss isolation */
    uint8_t sb[16], *se;
    uint64_t seqs[] = {5, 4, 6}, types[] = {QUICLY_FRAME_TYPE_PATH_STATUS_BACKUP, QUICLY_FRAME_TYPE_PATH_STATUS_AVAILABLE,
                                            QUICLY_FRAME_TYPE_PATH_STATUS_AVAILABLE};
    int expected_backup[] = {1, 1, 0};
    ok(new_path(client, 1, 1, (struct sockaddr *)&remote, (struct sockaddr *)&local) == 0);
    for (size_t i = 0; i < 3; ++i) {
        se = sb;
        se = quicly_encodev(se, 1);
        se = quicly_encodev(se, seqs[i]);
        struct st_quicly_handle_payload_state_t st = {.src = sb, .end = se, .frame_type = types[i]};
        ok(handle_path_status_frame(client, &st) == 0 && client->path_spaces[1]->is_backup == expected_backup[i]);
    }
    ok(quicly_set_cc(client, &quicly_cc_type_cubic) && client->path_spaces[1]->recovery->cc.type == &quicly_cc_type_cubic);

    quicly_path_space_t *other = client->path_spaces[1];
    ok(quicly_sentmap_prepare(&other->recovery->loss.sentmap, 0, quic_now - 1000, QUICLY_EPOCH_1RTT) == 0);
    quicly_sentmap_commit(&other->recovery->loss.sentmap, 1200, 0);
    other->recovery->packet_number = 2;
    other->recovery->last_retransmittable_sent_at = quic_now - 1000;
    other->recovery->loss.largest_acked_packet_plus1.per_epoch[QUICLY_EPOCH_1RTT] =
        other->recovery->loss.largest_acked_packet_plus1.all_ = 2;
    other->recovery->loss.loss_time = other->recovery->loss.alarm_at = quic_now - 1;
    uint64_t losses_before = client->super.stats.num_packets.lost, pn0 = client->path_spaces[0]->recovery->packet_number++;
    ok(quicly_sentmap_prepare(&client->path_spaces[0]->recovery->loss.sentmap, pn0, quic_now, QUICLY_EPOCH_1RTT) == 0);
    quicly_sentmap_commit(&client->path_spaces[0]->recovery->loss.sentmap, 0, 0);
    quicly_ack_frame_t ack = {.largest_acknowledged = pn0, .smallest_acknowledged = pn0, .ack_block_lengths = {1}};
    struct st_quicly_handle_payload_state_t ack_st = {.epoch = QUICLY_EPOCH_1RTT};
    lock_now(client, 0);
    ok(process_ack_frame_core(client, &ack_st, 0, &ack) == 0);
    ok(client->super.stats.num_packets.lost == losses_before && other->recovery->loss.sentmap.bytes_in_flight == 1200);
    size_t min_pkts;
    int restrict_send;
    ok(quicly_loss_on_alarm(&other->recovery->loss, quic_now, client->super.remote.transport_params.max_ack_delay, 1, &min_pkts,
                            &restrict_send, on_loss_detected) == 0);
    ok(client->super.stats.num_packets.lost == losses_before + 1 && other->recovery->loss.sentmap.bytes_in_flight == 0);
    unlock_now(client);
    free_multipath_regression_peers(client, server, saved);

    /* per-path ECN probing/isolation, distinct secondary egress AEAD, and delivery rate across rebinding */
    saved = setup_multipath_regression_peers(&client, &server, 0);
    quic_now += 5000;
    open_multipath_test_path(client);
    ok(client->path_spaces[1]->recovery->ecn.state == QUICLY_ECN_PROBING &&
       client->path_spaces[1]->recovery->ecn.probing_started_at == INT64_MAX);
    multipath_run(client, server, 20, -1, -1);
    ok(client->path_spaces[1]->recovery->ecn.probing_started_at >= 5000 && client->path_spaces[1]->recovery->egress_aead != NULL);
    ok(client->path_spaces[1]->recovery->egress_aead != client->application->cipher.egress.key.aead);
    client->path_spaces[0]->recovery->ecn.state = client->egress.ecn.state = QUICLY_ECN_PROBING;
    client->path_spaces[0]->recovery->packet_number = client->path_spaces[1]->recovery->packet_number = 50;
    quicly_ack_frame_t ack0 = {.largest_acknowledged = 40, .ecn_counts = {0, 40, 0}}, ack1 = {.largest_acknowledged = 40};
    quicly_cc_ecn_counts_t counts;
    handle_ecn_feedback(client, client->path_spaces[0], QUICLY_EPOCH_1RTT, &ack0, 1, &counts);
    client->path_spaces[1]->recovery->ecn.state = QUICLY_ECN_PROBING;
    handle_ecn_feedback(client, client->path_spaces[1], QUICLY_EPOCH_1RTT, &ack1, 0, &counts);
    ok(client->path_spaces[0]->recovery->ecn.state == QUICLY_ECN_ON &&
       client->path_spaces[1]->recovery->ecn.state == QUICLY_ECN_OFF);

    quicly_stream_t *rate_stream;
    ok(quicly_open_stream(client, &rate_stream, 0) == 0 && quicly_streambuf_egress_write(rate_stream, "queued", 6) == 0);
    for (size_t p = 0; p != 2; ++p)
        quicly_ratemeter_init(&client->path_spaces[p]->recovery->ratemeter);
    uint64_t p1_acked_before = client->path_spaces[1]->recovery->num_packets.bytes_acked;
    rate_test_ack(client, 0, 1000);
    rate_test_ack(client, 1, 200);
    size_t cand = encode_flat_path_index(1, 1);
    remote = loopback_addr(12346);
    lock_now(client, 0);
    ok(new_path(client, cand, 1, (struct sockaddr *)&remote, (struct sockaddr *)&local) == 0);
    get_path(client, cand)->probe_only = 0;
    ok(promote_path(client, cand) == 0 && client->path_spaces[1]->recovery->num_packets.bytes_acked == p1_acked_before + 200);
    unlock_now(client);
    for (int step = 0; step < 5; ++step) {
        quic_now += 10;
        rate_test_ack(client, 1, 200);
        rate_test_ack(client, 0, 1000);
    }
    quicly_rate_t r0, r1;
    quicly_ratemeter_report(&client->path_spaces[0]->recovery->ratemeter, &r0);
    quicly_ratemeter_report(&client->path_spaces[1]->recovery->ratemeter, &r1);
    ok(r0.latest == 100000 && r1.latest == 20000);
    free_multipath_regression_peers(client, server, saved);

    /* alt-egress policy inheritance, fractional PATH_ACK RTT, and unused-space close timeout */
    quic_ctx = orig;
    quic_ctx.alt_egress_ratio[0] = 255;
    quic_ctx.egress[1] = orig.egress[0];
    quic_ctx.egress[1].cc.init_cc = &quicly_cc_cubic_init;
    quic_ctx.egress[1].cc.initcwnd_packets = 14;
    quic_ctx.egress[1].pacing = 1;
    quic_now = INT64_C(1800000000000);
    saved = setup_multipath_regression_peers(&client, &server, 0);
    ok(quicly_get_alt_egress(client) == 1 && client->path_spaces[0]->recovery->cc.conf == &quic_ctx.egress[1].cc);
    quic_now_submillisec = 0.125;
    lock_now(client, 0);
    if (client->path_spaces[1] != NULL) {
        free_path_space(client->path_spaces[1]);
        client->path_spaces[1] = NULL;
    }
    ok(new_path(client, 1, 1, &fake_address.sa, &fake_address.sa) == 0);
    quicly_path_space_t *ps1 = client->path_spaces[1];
    ok(ps1->recovery->cc.conf == &quic_ctx.egress[1].cc && ps1->recovery->pacer != NULL &&
       ps1->recovery->pacer != client->path_spaces[0]->recovery->pacer);
    uint64_t pn1 = ps1->recovery->packet_number++;
    ok(quicly_sentmap_prepare(&ps1->recovery->loss.sentmap, pn1, client->stash.now_double, QUICLY_EPOCH_1RTT) == 0);
    quicly_sentmap_commit(&ps1->recovery->loss.sentmap, 1200, 0);
    ps1->recovery->last_retransmittable_sent_at = client->stash.now_double;
    unlock_now(client);
    quic_now_submillisec = 0.75;
    quicly_ack_frame_t fack = {.largest_acknowledged = pn1, .smallest_acknowledged = pn1, .ack_block_lengths = {1}};
    lock_now(client, 0);
    ok(process_ack_frame_core(client, &ack_st, ps1->path_id, &fack) == 0 && ps1->recovery->loss.rtt.latest == 0.625f);
    unlock_now(client);
    for (size_t i = 2; i < PTLS_ELEMENTSOF(client->path_spaces); ++i)
        if (client->path_spaces[i] != NULL)
            ok(client->path_spaces[i]->recovery == NULL);
    destroy_path_state(client, 1);
    double primary_exp = quicly_loss_get_sentmap_expiration_time(&client->path_spaces[0]->recovery->loss,
                                                                 client->super.remote.transport_params.max_ack_delay);
    ok(get_max_sentmap_expiration_time(client) == primary_exp);
    ok(quicly_close(client, 0, "unused spaces") == 0);
    int64_t expires_at = ceil(quic_now + quic_now_submillisec + primary_exp);
    quic_now_submillisec = 0;
    quicly_address_t dest, src;
    struct iovec dgram;
    uint8_t buf[1500];
    size_t cnt = 1;
    ok(quicly_send(client, &dest, &src, &dgram, &cnt, buf, sizeof(buf)) == 0 && cnt == 1);
    ok(quicly_get_first_timeout(client) == expires_at);
    quic_now = expires_at;
    cnt = 1;
    ok(quicly_send(client, &dest, &src, &dgram, &cnt, buf, sizeof(buf)) == QUICLY_ERROR_FREE_CONNECTION);
    free_multipath_regression_peers(client, server, saved);

    quic_ctx = orig;
    quic_now = saved_now;
}

static void abandon_update_packet(quicly_sentmap_t *map, uint64_t pn, quicly_sentmap_event_t event)
{
    quicly_sentmap_iter_t iter;
    quicly_sentmap_init_iter(map, &iter);
    const quicly_sent_packet_t *packet;
    while ((packet = quicly_sentmap_get(&iter))->packet_number != UINT64_MAX) {
        if (packet->packet_number == pn) {
            ok(quicly_sentmap_update(map, &iter, event) == 0);
            return;
        }
        quicly_sentmap_skip(&iter);
    }
    ok(!"packet missing from sentmap");
}

static void test_multipath_lifecycle(void)
{
    int64_t orig_now = quic_now;
    quicly_context_t orig = quic_ctx;

    /* path status, path 0 abandon with delayed stream + PATH_ACK + 3-PTO expiry, and ACK_FREQUENCY across abandon */
    {
        quicly_conn_t *client, *server;
        quicly_context_t saved = setup_multipath_regression_peers(&client, &server, 0);
        quic_ctx.ack_frequency = 1024;
        open_multipath_test_path(client);
        multipath_run(client, server, 25, -1, -1);
        ok(quicly_set_path_status(client, 1, 1) == 0 && client->path_spaces[1]->path_status.sequence == 0);
        ok(quicly_set_path_status(client, 1, 1) == 0 && client->path_spaces[1]->path_status.sequence == 0);
        ok(quicly_set_path_status(client, 1, 0) == 0 && client->path_spaces[1]->path_status.sequence == 1);

        client->path_spaces[0]->recovery->cc.num_loss_episodes = client->path_spaces[1]->recovery->cc.num_loss_episodes =
            QUICLY_FIRST_ACK_FREQUENCY_LOSS_EPISODE;
        client->path_spaces[0]->recovery->cc.cwnd = 9 * client->path_spaces[0]->recovery->max_udp_payload_size;
        client->path_spaces[1]->recovery->cc.cwnd = 6 * client->path_spaces[1]->recovery->max_udp_payload_size;
        client->egress.ack_frequency.update_at = 0;
        quicly_stream_t *af_stream;
        ok(quicly_open_stream(client, &af_stream, 0) == 0);
        ok(quicly_streambuf_egress_write(af_stream, "probe", 5) == 0);
        multipath_run(client, server, 10, -1, -1);
        ok(server->path_spaces[0]->recovery->pn_space->packet_tolerance == 6 &&
           server->path_spaces[1]->recovery->pn_space->packet_tolerance == 6);

        /* hold back server stream packet on path 0 until after client abandons path 0 */
        quicly_stream_t *s_stream;
        ok(quicly_open_stream(server, &s_stream, 0) == 0);
        ok(quicly_streambuf_egress_write(s_stream, "delayed stream", 14) == 0);
        quicly_send_context_t sc;
        struct iovec delayed_dg;
        uint8_t delayed_buf[1500];
        test_setup_send_context(server, &sc, &delayed_dg, delayed_buf, sizeof(delayed_buf));
        ok(quicly_send_stream(s_stream, &sc) == 0 && commit_send_packet(server, &sc, 0) == 0);
        update_send_alarm(server, scheduler_can_send(server), server->path_spaces[0]);
        unlock_now(server);

        ok(quicly_abandon_path(client, 0, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0);
        quicly_decoded_packet_t dec;
        ok(decode_packets(&dec, &delayed_dg, 1) == 1 && quicly_receive(client, NULL, &fake_address.sa, &dec) == 0);
        ok(multipath_received_length(client, s_stream->stream_id) == 14 &&
           client->path_spaces[0]->recovery->pn_space->send_ack_at == 0);
        transmit_multipath(client, server);
        ok(s_stream->sendstate.acked.ranges[0].end == 14);

        uint64_t srv_max_pid_before = server->super.local.max_path_id;
        quicly_loss_t *loss0 = &client->path_spaces[0]->recovery->loss;
        double pto0 = quicly_rtt_get_pto(&loss0->rtt, client->super.remote.transport_params.max_ack_delay, loss0->conf->min_pto);
        /* local abandon stays retained past 3 PTOs until reciprocal PATH_ABANDON arrives, then expires 3 PTOs after receipt */
        quic_now = ceil(get_path(client, 0)->abandoned_at + 4 * pto0);
        multipath_run(client, server, 5, -1, -1);
        ok(client->path_spaces[0]->peer_abandon_received && get_path(client, 0)->abandoned_at != INT64_MAX);
        pto0 = quicly_rtt_get_pto(&loss0->rtt, client->super.remote.transport_params.max_ack_delay, loss0->conf->min_pto);
        quicly_loss_t *srv_loss0 = &server->path_spaces[0]->recovery->loss;
        double srv_pto0 =
            quicly_rtt_get_pto(&srv_loss0->rtt, server->super.remote.transport_params.max_ack_delay, srv_loss0->conf->min_pto);
        int64_t exp_at = ceil(get_path(client, 0)->abandoned_at + 3 * pto0);
        int64_t srv_exp_at = ceil(get_path(server, 0)->abandoned_at + 3 * srv_pto0);
        quic_now = exp_at > srv_exp_at ? exp_at : srv_exp_at;
        multipath_run(client, server, 5, -1, -1);
        ok(get_path(client, 0)->abandoned_at == INT64_MAX && get_path(server, 0)->abandoned &&
           server->super.local.max_path_id == srv_max_pid_before + 1);

        client->path_spaces[1]->recovery->cc.cwnd = 8 * client->path_spaces[1]->recovery->max_udp_payload_size;
        client->egress.ack_frequency.update_at = 0;
        ok(quicly_streambuf_egress_write(af_stream, "probe", 5) == 0);
        multipath_run(client, server, 10, -1, -1);
        ok(server->path_spaces[1]->recovery->pn_space->packet_tolerance == 8);
        free_multipath_regression_peers(client, server, saved);
    }

    /* abandoned-path CID ignore, unopened-path abandon status/PN preservation, and PATH_ABANDON on candidate tuple */
    {
        quicly_conn_t *client, *server;
        quicly_context_t saved = setup_multipath_regression_peers(&client, &server, 0);
        open_multipath_test_path(client);
        multipath_run(client, server, 25, -1, -1);

        /* PATH_ABANDON received on a candidate address must keep the candidate alive during do_receive without promoting it */
        size_t srv_cand = encode_flat_path_index(1, 1);
        struct sockaddr_in cand_peer = loopback_addr(20055);
        lock_now(server, 0);
        ok(new_path(server, srv_cand, 1, (struct sockaddr *)&cand_peer, &fake_address.sa) == 0);
        get_path(server, srv_cand)->validated = 1;
        unlock_now(server);
        uint8_t ab_frame[16], *ab_p = quicly_encode_path_abandon_frame(ab_frame, 1, QUICLY_PATH_ABANDON_ERROR_APPLICATION);
        ok(send_raw_1rtt_frame(client, server, 1, &fake_address.sa, (struct sockaddr *)&cand_peer, ab_frame,
                               (size_t)(ab_p - ab_frame)) == 0);
        ok(get_path(server, 1)->abandoned && get_path(server, srv_cand) != NULL && get_path(server, srv_cand)->abandoned);
        ok(server->path_spaces[1]->recovery->pn_space->send_ack_at == 0);

        /* reordered CIDs on abandoned path 1 ignored before and after retention expiry */
        ok(quicly_abandon_path(client, 1, 0) == 0);
        uint8_t reset[40];
        memset(reset, 0xcd, sizeof(reset));
        quicly_decoded_packet_t reset_pkt = {.octets = ptls_iovec_init(reset, sizeof(reset))};
        deliver_multipath_cid(server, client, 0, 1, 4, 0, reset + 24);
        ok(!is_stateless_reset(client, &reset_pkt));
        lock_now(client, 0);
        ok(expire_abandoned_path_state(client, 1) == 0);
        unlock_now(client);
        deliver_multipath_cid(server, client, 0, 1, 4, 0, reset + 24);
        ok(!is_stateless_reset(client, &reset_pkt) && find_path_space_by_id(client, 1) == NULL);

        /* unopened path 2 abandoned by peer cancels queued local PATH_STATUS and remains dormant */
        ok(quicly_set_path_status(client, 2, 1) == 0);
        ok(client->path_spaces[2]->recovery == NULL);
        ab_p = quicly_encode_path_abandon_frame(ab_frame, 2, QUICLY_PATH_ABANDON_ERROR_APPLICATION);
        ok(send_raw_1rtt_frame(server, client, 0, NULL, &fake_address.sa, ab_frame, (size_t)(ab_p - ab_frame)) == 0);
        ok(path_id_is_abandoned(client, 2) && client->path_spaces[2]->path_status.sender == QUICLY_SENDER_STATE_NONE);
        quicly_send_context_t s;
        struct iovec raw;
        uint8_t pktbuf[1500];
        test_setup_send_context(server, &s, &raw, pktbuf, sizeof(pktbuf));
        s.dcid = &server->path_spaces[2]->remote_cid_set.cids[0].cid;
        ok(do_allocate_frame(server, &s, 1, ALLOCATE_FRAME_TYPE_ACK_ELICITING) == 0);
        *s.dst++ = QUICLY_FRAME_TYPE_PING;
        uint32_t saved_pid = get_path(server, 0)->path_id;
        get_path(server, 0)->path_id = 2;
        ok(commit_send_packet(server, &s, 0) == 0);
        get_path(server, 0)->path_id = saved_pid;
        unlock_now(server);
        quicly_decoded_packet_t dec;
        ok(decode_packets(&dec, &raw, 1) == 1);
        ok(quicly_receive(client, &fake_address.sa, (struct sockaddr *)&cand_peer, &dec) == QUICLY_ERROR_PACKET_IGNORED);
        ok(client->path_spaces[2]->recovery == NULL);
        free_multipath_regression_peers(client, server, saved);
    }

    /* retired_path_abandon loss, retransmit, and late ACK after slot reuse */
    {
        quicly_conn_t *client, *server;
        quicly_context_t saved = setup_multipath_regression_peers(&client, &server, 0);
        open_multipath_test_path(client);
        multipath_run(client, server, 25, -1, -1);
        ok(quicly_abandon_path(client, 1, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0);
        uint64_t first_pn = client->path_spaces[0]->recovery->packet_number;
        quicly_address_t dst, src;
        struct iovec dgram;
        uint8_t buf[1500];
        size_t cnt = 1;
        ok(quicly_send(client, &dst, &src, &dgram, &cnt, buf, sizeof(buf)) == 0 && cnt == 1);
        lock_now(client, 0);
        ok(expire_abandoned_path_state(client, 1) == 0 && client->path_spaces[1] == NULL);
        unlock_now(client);
        ok(client->retired_path_abandon != NULL && client->retired_path_abandon->sender == QUICLY_SENDER_STATE_UNACKED);
        quicly_sentmap_t *map = &client->path_spaces[0]->recovery->loss.sentmap;
        abandon_update_packet(map, first_pn, QUICLY_SENTMAP_EVENT_LOST);
        ok(client->retired_path_abandon->sender == QUICLY_SENDER_STATE_SEND);
        uint64_t retry_pn = client->path_spaces[0]->recovery->packet_number;
        cnt = 1;
        ok(quicly_send(client, &dst, &src, &dgram, &cnt, buf, sizeof(buf)) == 0 && cnt == 1);
        lock_now(client, 0);
        ok(new_path(client, 2, 2, &fake_address.sa, &fake_address.sa) == 0);
        unlock_now(client);
        ok(quicly_abandon_path(client, 2, QUICLY_PATH_ABANDON_ERROR_UNSTABLE_OR_POOR) == 0);
        lock_now(client, 0);
        ok(expire_abandoned_path_state(client, 2) == 0 && alloc_path_space(client, 1, 5) == 0);
        unlock_now(client);
        abandon_update_packet(map, first_pn, QUICLY_SENTMAP_EVENT_ACKED);
        ok(client->retired_path_abandon->path_id == 2 && client->retired_path_abandon->next == NULL);
        abandon_update_packet(map, retry_pn, QUICLY_SENTMAP_EVENT_LOST);
        abandon_update_packet(map, retry_pn, QUICLY_SENTMAP_EVENT_ACKED);
        ok(client->path_spaces[1]->path_id == 5 && client->retired_path_abandon->path_id == 2);
        free_multipath_regression_peers(client, server, saved);
    }

    /* resource-limit rejection (including asymmetric remote.max_path_id deferral) */
    {
        quic_ctx.cid_encryptor = new_test_mp_encryptor();
        quicly_context_t c_ctx = quic_ctx, s_ctx = quic_ctx;
        c_ctx.transport_params.initial_max_path_id = QUICLY_MAX_PATH_SPACES - 2;
        s_ctx.transport_params.initial_max_path_id = QUICLY_MAX_PATH_SPACES;
        quicly_conn_t *client, *server;
        setup_asymmetric_peers(&client, &server, &c_ctx, &s_ctx, 1, 1);
        /* fill server's remaining secondary slots, then client sends CID for next path while client's max_path_id is lower */
        uint8_t token[16] = {0};
        for (uint32_t pid = QUICLY_MAX_PATH_SPACES - 1; pid <= QUICLY_MAX_PATH_SPACES; ++pid)
            deliver_multipath_cid(client, server, 0, pid, 0, 0, token);
        ok(server->retired_path_abandon != NULL && server->retired_path_abandon->path_id == QUICLY_MAX_PATH_SPACES);
        multipath_run(client, server, 10, -1, -1);
        /* server must not emit deferred PATH_ABANDON while server->remote.max_path_id == 2; client stays connected */
        ok(quicly_get_state(client) == QUICLY_STATE_CONNECTED && server->retired_path_abandon != NULL);
        /* once client raises MAX_PATH_ID, server emits the deferred resource-limit PATH_ABANDON */
        client->super.local.max_path_id = QUICLY_MAX_PATH_SPACES;
        client->egress.max_path_id = QUICLY_SENDER_STATE_SEND;
        client->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        multipath_run(client, server, 30, -1, -1);
        ok(quicly_get_state(client) == QUICLY_STATE_CONNECTED && server->retired_path_abandon == NULL);
        ok(path_id_is_abandoned(client, QUICLY_MAX_PATH_SPACES));
        deliver_multipath_cid(client, server, 0, QUICLY_MAX_PATH_SPACES + 1, 0, 0, token);
        ok(quicly_get_state(server) == QUICLY_STATE_CLOSING);
        free_multipath_regression_peers(client, server, orig);
        quic_ctx = orig;
    }

    /* dynamic MAX_PATH_ID, never-bound secondary abandon replenishment, 1200-MTU clamp, disable_migration, NO_VIABLE_PATH */
    {
        quic_ctx.cid_encryptor = new_test_mp_encryptor();
        quicly_context_t c_ctx = quic_ctx, s_ctx = quic_ctx;
        c_ctx.transport_params.enable_multipath = s_ctx.transport_params.enable_multipath = 1;
        c_ctx.transport_params.initial_max_path_id = 4;
        s_ctx.transport_params.initial_max_path_id = 0;
        s_ctx.transport_params.max_udp_payload_size = 1200;
        quicly_conn_t *client, *server;
        setup_asymmetric_peers(&client, &server, &c_ctx, &s_ctx, 1, 1);
        struct sockaddr_in remote = loopback_addr(10000), local = loopback_addr(20000);
        ok(quicly_open_path(client, (struct sockaddr *)&remote, (struct sockaddr *)&local) == QUICLY_ERROR_PACKET_IGNORED);
        ok(client->egress.paths_blocked.sender == QUICLY_SENDER_STATE_SEND);
        multipath_run(client, server, 10, -1, -1);

        server->super.local.max_path_id = 1;
        provision_multipath_cids(server);
        server->egress.max_path_id = QUICLY_SENDER_STATE_SEND;
        server->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        multipath_run(client, server, 20, -1, -1);
        ok(client->super.remote.max_path_id == 1);

        /* abandon path 1 before sending any packet on it; server replenishes credit so replacement path 2 opens */
        ok(quicly_open_path(client, (struct sockaddr *)&remote, (struct sockaddr *)&local) == 0);
        ok(client->path_spaces[1]->recovery->max_udp_payload_size == 1200);
        ok(quicly_abandon_path(client, 1, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0);
        multipath_run(client, server, 25, -1, -1);
        quic_now += 2000;
        multipath_run(client, server, 25, -1, -1);
        ok(client->super.remote.max_path_id >= 2);
        local = loopback_addr(20100);
        ok(quicly_open_path(client, (struct sockaddr *)&remote, (struct sockaddr *)&local) == 0);
        quicly_address_t dst_a, src_a;
        struct iovec out_dg;
        uint8_t out_buf[1500];
        size_t out_cnt = 1;
        ok(quicly_send(client, &dst_a, &src_a, &out_dg, &out_cnt, out_buf, sizeof(out_buf)) == 0 && out_cnt == 1);
        ok(out_dg.iov_len <= 1200);
        quicly_decoded_packet_t dec;
        ok(decode_packets(&dec, &out_dg, 1) == 1 && quicly_receive(server, &dst_a.sa, &src_a.sa, &dec) == 0);
        multipath_run(client, server, 25, -1, -1);
        size_t repl = client->path_spaces[1] != NULL ? 1 : 2;
        ok(quicly_is_path_available(client, repl));

        /* abandon path 0, then peer abandons last viable path -> local CLOSING with NO_VIABLE_PATH */
        ok(quicly_abandon_path(client, 0, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0);
        multipath_run(client, server, 10, -1, -1);
        server->path_spaces[1]->path_abandon.sender = QUICLY_SENDER_STATE_SEND;
        server->path_spaces[1]->path_abandon.error_code = 0;
        server->egress.pending_flows |= QUICLY_PENDING_FLOW_OTHERS_BIT;
        ok(transmit_multipath(server, client) > 0 && quicly_get_state(client) == QUICLY_STATE_CLOSING);
        uint64_t close_ft = 0;
        const char *close_reason = NULL;
        int close_is_remote = 1;
        ok(quicly_get_close_reason(client, &close_ft, &close_reason, &close_is_remote) == QUICLY_TRANSPORT_ERROR_NO_VIABLE_PATH);
        ok(!close_is_remote && close_ft == QUICLY_FRAME_TYPE_PATH_ABANDON);
        free_multipath_regression_peers(client, server, orig);

        /* disable_active_migration restricts handshake address on client and declines route cleanly on server */
        quicly_context_t dm_saved = setup_multipath_regression_peers(&client, &server, 1);
        struct sockaddr_in alt = loopback_addr(23456);
        alt.sin_addr = fake_address.sin.sin_addr;
        local.sin_addr = fake_address.sin.sin_addr;
        ok(quicly_open_path(client, &fake_address.sa, (struct sockaddr *)&local) == QUICLY_ERROR_PACKET_IGNORED);
        ok(quicly_open_path(client, (struct sockaddr *)&alt, (struct sockaddr *)&local) == 0);
        get_path(client, 0)->address.remote.sin = alt;
        ok(quicly_open_path(client, &fake_address.sa, (struct sockaddr *)&local) == QUICLY_ERROR_PACKET_IGNORED);
        out_cnt = 1;
        ok(quicly_send(client, &dst_a, &src_a, &out_dg, &out_cnt, out_buf, sizeof(out_buf)) == 0 && out_cnt == 1);
        uint8_t copy_buf[1500];
        memcpy(copy_buf, out_dg.iov_base, out_dg.iov_len);
        struct iovec copy_dg = {.iov_base = copy_buf, .iov_len = out_dg.iov_len};
        ok(decode_packets(&dec, &out_dg, 1) == 1);
        ok(quicly_receive(server, &fake_address.sa, (struct sockaddr *)&local, &dec) == QUICLY_ERROR_PACKET_IGNORED);
        ok(quicly_get_state(server) == QUICLY_STATE_CONNECTED && get_path(server, 1) == NULL);
        ok(decode_packets(&dec, &copy_dg, 1) == 1);
        ok(quicly_receive(server, NULL, (struct sockaddr *)&local, &dec) == 0 && get_path(server, 1) != NULL);
        free_multipath_regression_peers(client, server, dm_saved);
    }

    quic_ctx = orig;
    quic_now = orig_now;
}

static void test_multipath_scheduling(void)
{
    int64_t saved_now = quic_now;
    quicly_context_t orig = quic_ctx;

    /* multi-path round-robin active use and non-eviction when all path spaces are occupied */
    {
        test_rr_next_path_index = 0;
        quic_ctx.path_scheduler = &test_round_robin_path_scheduler;
        quicly_conn_t *client, *server;
        quicly_context_t saved = setup_multipath_regression_peers_limit(&client, &server, 0, QUICLY_MAX_PATH_SPACES);
        struct sockaddr_in remotes[QUICLY_MAX_PATH_SPACES - 1], locals[QUICLY_MAX_PATH_SPACES - 1];
        for (size_t i = 0; i < PTLS_ELEMENTSOF(remotes); ++i) {
            remotes[i] = loopback_addr((uint16_t)(10000 + i));
            locals[i] = loopback_addr((uint16_t)(20000 + i));
            ok(quicly_open_path(client, (struct sockaddr *)&remotes[i], (struct sockaddr *)&locals[i]) == 0);
        }
        multipath_run(client, server, 5 * QUICLY_MAX_PATH_SPACES, -1, -1);
        uint64_t sent_before[QUICLY_MAX_PATH_SPACES];
        for (size_t i = 0; i < QUICLY_MAX_PATH_SPACES; ++i) {
            ok(quicly_is_path_available(client, i) && quicly_is_path_available(server, i));
            sent_before[i] = client->path_spaces[i]->recovery->num_packets.sent;
        }
        quicly_stream_t *stream;
        ok(quicly_open_stream(client, &stream, 0) == 0);
        for (size_t i = 0; i < 5 * QUICLY_MAX_PATH_SPACES; ++i) {
            quicly_streambuf_egress_write(stream, "hello multipath test", 20);
            multipath_round(client, server, -1, -1);
        }
        for (size_t i = 0; i < QUICLY_MAX_PATH_SPACES; ++i)
            ok(client->path_spaces[i]->recovery->num_packets.sent > sent_before[i]);
        size_t ignored;
        ok(open_path(client, &ignored, QUICLY_MAX_PATH_SPACES, (struct sockaddr *)&remotes[0], (struct sockaddr *)&locals[0]) ==
           QUICLY_ERROR_PACKET_IGNORED);
        free_multipath_regression_peers(client, server, saved);
        quic_ctx = orig;
    }

    /* per-path pacing burst limit and progress wakeup */
    {
        quic_ctx.egress[0].pacing = 1;
        test_rr_next_path_index = 0;
        quic_ctx.path_scheduler = &test_round_robin_path_scheduler;
        quicly_conn_t *client, *server;
        quicly_context_t saved = setup_multipath_regression_peers(&client, &server, 0);
        open_multipath_test_path(client);
        multipath_run(client, server, 40, -1, -1);
        uint64_t sent_before[2];
        for (size_t i = 0; i < 2; ++i) {
            quicly_path_space_t *ps = client->path_spaces[i];
            ps->recovery->cc.cwnd = 1024 * 1024;
            ps->recovery->loss.rtt.latest = ps->recovery->loss.rtt.smoothed = 20000;
            quicly_pacer_reset(ps->recovery->pacer);
            sent_before[i] = ps->recovery->num_packets.bytes_sent;
        }
        quicly_stream_t *stream;
        ok(quicly_open_stream(client, &stream, 0) == 0);
        uint8_t data[30000] = {0};
        ok(quicly_streambuf_egress_write(stream, data, sizeof(data)) == 0);
        for (size_t i = 0; i < 32; ++i)
            transmit_multipath(client, server);
        for (size_t i = 0; i < 2; ++i) {
            uint64_t sent = client->path_spaces[i]->recovery->num_packets.bytes_sent - sent_before[i];
            ok(sent > 0 && sent <= QUICLY_PACER_BURST_HIGH * client->path_spaces[i]->recovery->max_udp_payload_size);
        }
        int64_t wake_at = quicly_get_first_timeout(client);
        ok(wake_at > quic_now && wake_at <= quic_now + 200);
        quic_now = wake_at;
        ok(transmit_multipath(client, server) != 0);
        free_multipath_regression_peers(client, server, saved);
        quic_ctx = orig;
    }

    /* single-PTO backup holdoff, blackhole failover + primary restoration, and full-flight PTO=2 failover */
    quic_ctx.egress[0].cc.initcwnd_packets = 32;
    quicly_path_scheduler_t *schedulers[] = {&quicly_default_path_scheduler, &test_round_robin_path_scheduler};
    for (size_t n = 0; n < PTLS_ELEMENTSOF(schedulers); ++n) {
        test_rr_next_path_index = 0;
        quicly_conn_t *client, *server;
        quicly_context_t saved = setup_multipath_scheduling_peers(&client, &server, schedulers[n]);
        quicly_stream_t *stream;
        ok(quicly_open_stream(client, &stream, 0) == 0);
        ok(quicly_streambuf_egress_write(stream, "primary only", 12) == 0);

        /* single PTO on primary must not fail over to backup */
        uint64_t backup_before = client->path_spaces[1]->recovery->num_packets.bytes_sent;
        for (size_t i = 0; i < 1000 && client->path_spaces[0]->recovery->loss.pto_count <= 0; ++i)
            multipath_round(client, server, 0, 0);
        ok(client->path_spaces[0]->recovery->loss.pto_count == 1 &&
           client->path_spaces[1]->recovery->num_packets.bytes_sent == backup_before);
        for (size_t i = 0; i < 200 && multipath_received_length(server, stream->stream_id) < 12; ++i)
            multipath_round(client, server, -1, -1);
        ok(multipath_received_length(server, stream->stream_id) == 12);

        /* full 30KB flight blackholed on primary requeues at PTO=2 onto backup; restoring primary returns traffic to path 0 */
        uint8_t bulk[30000];
        for (size_t i = 0; i < sizeof(bulk); ++i)
            bulk[i] = (uint8_t)(i * 7 + 3);
        ok(quicly_streambuf_egress_write(stream, bulk, sizeof(bulk)) == 0);
        while (transmit_multipath_with_loss(client, server, 0) != 0)
            ;
        for (size_t i = 0; i < 2000 && client->path_spaces[0]->recovery->loss.pto_count < 2; ++i)
            multipath_round(client, server, 0, 0);
        for (size_t i = 0; i < 50 && multipath_received_length(server, stream->stream_id) < 12 + sizeof(bulk); ++i)
            multipath_round(client, server, 0, 0);
        ok(multipath_received_length(server, stream->stream_id) == 12 + sizeof(bulk));

        for (size_t i = 0; i < 3000 && client->path_spaces[0]->recovery->loss.pto_count != 0; ++i)
            multipath_round(client, server, -1, -1);
        ok(client->path_spaces[0]->recovery->loss.pto_count == 0);
        multipath_run(client, server, 50, -1, -1);
        backup_before = client->path_spaces[1]->recovery->num_packets.bytes_sent;
        ok(quicly_streambuf_egress_write(stream, "restored", 8) == 0);
        multipath_run(client, server, 50, -1, -1);
        ok(multipath_received_length(server, stream->stream_id) == 20 + sizeof(bulk));
        ok(client->path_spaces[1]->recovery->num_packets.bytes_sent == backup_before);
        free_multipath_regression_peers(client, server, saved);
    }

    quic_ctx = orig;
    quic_now = saved_now;
}

typedef struct st_custom_recovery_policy_t {
    unsigned eligible;
    size_t preferred;
    size_t maintenance_packets, data_packets;
    int duplicate_packets;
    size_t received_datagrams;
} custom_recovery_policy_t;

static int custom_recovery_eligible(quicly_path_scheduler_t *self, quicly_conn_t *conn, size_t path_index)
{
    (void)self;
    custom_recovery_policy_t *policy = *quicly_get_data(conn);
    return path_index < 32 && (policy->eligible & (1u << path_index)) != 0;
}

static quicly_error_t custom_recovery_send_data(quicly_path_scheduler_t *self, quicly_conn_t *conn, quicly_send_context_t *s)
{
    custom_recovery_policy_t *policy = *quicly_get_data(conn);
    size_t count = 0, first = policy->preferred;
    quicly_path_stats_t health;
    if (quicly_get_path_stats(conn, first, &health) == 0 && health.pto_count >= 2)
        first ^= 1;
    for (size_t n = 0; n < 2; ++n) {
        size_t index = first ^ n;
        if (!custom_recovery_eligible(self, conn, index) || !quicly_is_path_available(conn, index))
            continue;
        quicly_error_t ret = quicly_send_on_path(conn, s, index, &count);
        if (ret != 0)
            return ret;
        if (count != 0) {
            policy->data_packets += count;
            break;
        }
    }
    return 0;
}

static int custom_recovery_can_send_data(quicly_path_scheduler_t *self, quicly_conn_t *conn, size_t path_index)
{
    quicly_path_stats_t st, alt;
    if (!custom_recovery_eligible(self, conn, path_index) || quicly_get_path_stats(conn, path_index, &st) != 0)
        return 0;
    if (st.pto_count < 2)
        return 1;
    size_t other = path_index ^ 1;
    return !custom_recovery_eligible(self, conn, other) || !quicly_is_path_available(conn, other) ||
           quicly_get_path_stats(conn, other, &alt) != 0 || alt.pto_count >= 2;
}

static quicly_path_scheduler_t custom_recovery_scheduler = {custom_recovery_send_data, custom_recovery_eligible,
                                                            custom_recovery_can_send_data};

static void custom_recovery_receive_datagram(quicly_receive_datagram_frame_t *self, quicly_conn_t *conn, ptls_iovec_t payload)
{
    (void)self;
    (void)payload;
    custom_recovery_policy_t *policy = *quicly_get_data(conn);
    ++policy->received_datagrams;
}

typedef struct st_custom_recovery_fixture_t {
    quicly_conn_t *client, *server;
    custom_recovery_policy_t client_policy, server_policy;
    quicly_context_t saved;
    int64_t saved_now, bound;
} custom_recovery_fixture_t;

static void custom_recovery_setup(custom_recovery_fixture_t *f)
{
    *f = (custom_recovery_fixture_t){
        .saved = quic_ctx, .saved_now = quic_now, .client_policy = {.eligible = 3}, .server_policy = {.eligible = 3}};
    static quicly_receive_datagram_frame_t receiver = {custom_recovery_receive_datagram};
    quic_ctx.transport_params.max_datagram_frame_size = 1200;
    quic_ctx.transport_params.max_data = 1024 * 1024;
    quic_ctx.transport_params.max_stream_data.bidi_local = quic_ctx.transport_params.max_stream_data.bidi_remote = 1024 * 1024;
    quic_ctx.receive_datagram_frame = &receiver;
    setup_multipath_scheduling_peers(&f->client, &f->server, &quicly_default_path_scheduler);
    *quicly_get_data(f->client) = &f->client_policy;
    *quicly_get_data(f->server) = &f->server_policy;
    quic_ctx.path_scheduler = &custom_recovery_scheduler;
    f->bound = (int64_t)ceil(64 * get_max_pto(f->client)) + 100;
}

static void custom_recovery_free(custom_recovery_fixture_t *f)
{
    free_multipath_regression_peers(f->client, f->server, f->saved);
    quic_now = f->saved_now;
}

static size_t custom_recovery_transmit(quicly_conn_t *src, quicly_conn_t *dst, unsigned drop, size_t budget)
{
    quicly_address_t remote, local;
    struct iovec datagrams[16];
    uint8_t buffer[16 * 1500];
    size_t count = budget;
    quicly_stats_t before, after;
    quicly_get_stats(src, &before);
    ok(quicly_send(src, &remote, &local, datagrams, &count, buffer, budget * 1500) == 0);
    quicly_get_stats(src, &after);
    if (count != 0) {
        custom_recovery_policy_t *policy = *quicly_get_data(src);
        if (before.num_frames_sent.stream == after.num_frames_sent.stream &&
            before.num_frames_sent.datagram == after.num_frames_sent.datagram)
            policy->maintenance_packets += count;
        size_t path = local.sin.sin_port == 0 ? 0 : 1;
        ok(custom_recovery_eligible(&custom_recovery_scheduler, src, path) && count <= budget);
        if ((drop & (1u << path)) == 0) {
            quicly_decoded_packet_t decoded[32];
            size_t packets = decode_packets(decoded, datagrams, count);
            for (size_t i = 0; i < packets; ++i) {
                quicly_error_t ret = quicly_receive(dst, &remote.sa, &local.sa, decoded + i);
                ok(ret == 0 || ret == QUICLY_ERROR_PACKET_IGNORED);
                if (policy->duplicate_packets) {
                    ret = quicly_receive(dst, &remote.sa, &local.sa, decoded + i);
                    ok(ret == 0 || ret == QUICLY_ERROR_PACKET_IGNORED);
                }
            }
        }
    }
    return count;
}

static void custom_recovery_round(custom_recovery_fixture_t *f, unsigned drop, size_t budget)
{
    ++quic_now;
    custom_recovery_transmit(f->client, f->server, drop, budget);
    custom_recovery_transmit(f->server, f->client, drop, budget);
}

static size_t multipath_progress_nat_transmit(custom_recovery_fixture_t *f, int from_client)
{
    quicly_conn_t *src = from_client ? f->client : f->server, *dst = from_client ? f->server : f->client;
    quicly_address_t remote, local;
    struct iovec datagram;
    uint8_t buffer[1500];
    size_t count = 1;
    ok(quicly_send(src, &remote, &local, &datagram, &count, buffer, sizeof(buffer)) == 0);
    if (count != 0) {
        if (from_client && local.sin.sin_port == htons(20000))
            local.sin.sin_port = htons(20001);
        if (!from_client && remote.sin.sin_port == htons(20001))
            remote.sin.sin_port = htons(20000);
        deliver_multipath_datagrams(dst, &remote.sa, &local.sa, &datagram, count);
    }
    return count != 0 ? datagram.iov_len : 0;
}

static void test_multipath_custom_recovery(void)
{
    /* sustained bidirectional blackhole failover + duplicate-packet resilience + maintenance recovery */
    {
        custom_recovery_fixture_t f;
        custom_recovery_setup(&f);
        quicly_stream_t *stream, *reverse;
        ok(quicly_open_stream(f.client, &stream, 0) == 0 && quicly_open_stream(f.server, &reverse, 0) == 0);
        uint8_t initial[8000];
        for (size_t i = 0; i < sizeof(initial); ++i)
            initial[i] = (uint8_t)(i * 13);
        ok(quicly_streambuf_egress_write(stream, initial, sizeof(initial)) == 0);
        ok(custom_recovery_transmit(f.client, f.server, 1, 16) != 0);
        f.server_policy.duplicate_packets = 1;
        f.server_policy.preferred = 1;
        int64_t until = quic_now + f.bound;
        while (quic_now < until && multipath_received_length(f.server, stream->stream_id) < sizeof(initial)) {
            ok(quicly_streambuf_egress_write(stream, initial, 64) == 0);
            ok(quicly_streambuf_egress_write(reverse, initial, 64) == 0);
            custom_recovery_round(&f, 1, 16);
        }
        ok(multipath_received_length(f.server, stream->stream_id) >= sizeof(initial));
        quicly_path_stats_t health = {0};
        ok(quicly_get_path_stats(f.client, 0, &health) == 0 && health.pto_count >= 2 && !health.abandoned);
        f.client_policy.preferred = 1;
        until = quic_now + f.bound;
        while (quic_now < until && health.pto_count != 0) {
            custom_recovery_round(&f, 0, 1);
            ok(quicly_get_path_stats(f.client, 0, &health) == 0);
        }
        ok(health.pto_count == 0 && f.client_policy.maintenance_packets != 0);

        /* dynamic socket removal routes over path 1; zero eligible sockets still advance to idle expiration */
        f.server_policy.duplicate_packets = 0;
        f.client_policy.eligible = f.server_policy.eligible = 2;
        size_t before_len = multipath_received_length(f.server, stream->stream_id);
        ok(quicly_streambuf_egress_write(stream, "path1", 5) == 0);
        until = quic_now + f.bound;
        while (quic_now < until && multipath_received_length(f.server, stream->stream_id) < before_len + 5)
            custom_recovery_round(&f, 0, 16);
        ok(multipath_received_length(f.server, stream->stream_id) >= before_len + 5);

        f.client_policy.eligible = f.server_policy.eligible = 0;
        int64_t expires = f.client->idle_timeout.at;
        for (size_t calls = 0; calls < 64 && quic_now < expires; ++calls) {
            custom_recovery_transmit(f.client, f.server, 0, 1);
            int64_t next = quicly_get_first_timeout(f.client);
            ok(next > quic_now);
            quic_now = next;
        }
        quicly_address_t remote, local;
        struct iovec pkt;
        uint8_t buf[1500];
        size_t cnt = 1;
        ok(quicly_send(f.client, &remote, &local, &pkt, &cnt, buf, sizeof(buf)) == QUICLY_ERROR_FREE_CONNECTION && cnt == 0);
        custom_recovery_free(&f);
    }

    /* path stats across candidate/reused slots, maintenance idempotence, cwnd/pacer/amp limits, and 0-socket close/handshake */
    {
        quicly_context_t saved_ctx = quic_ctx;
        quic_ctx.egress[0].pacing = 1;
        custom_recovery_fixture_t f;
        custom_recovery_setup(&f);
        quicly_path_stats_t h = {0};
        ok(quicly_get_path_stats(f.client, 1, &h) == 0 && h.validated && h.peer_is_backup && !h.probe_only);
        ok(quicly_get_path_stats(f.client, SIZE_MAX, &h) == -1 && quicly_get_path_stats(f.client, 3, &h) == -1);

        struct sockaddr_in remote = loopback_addr(30000), local = loopback_addr(40000);
        size_t cand;
        lock_now(f.client, 1);
        ok(open_path(f.client, &cand, 1, (struct sockaddr *)&remote, (struct sockaddr *)&local) == 0);
        unlock_now(f.client);
        ok(quicly_get_path_stats(f.client, cand, &h) == 0 && h.probe_only && !h.validated);
        ok(delete_path(f.client, cand) == 0 && quicly_get_path_stats(f.client, cand, &h) == 0 && h.abandoned && !h.validated);
        ok(destroy_path_state(f.client, cand) == 0 && quicly_get_path_stats(f.client, cand, &h) == -1);

        /* maintenance idempotence and cwnd/pacer/amplification bounds */
        quicly_stream_t *stream;
        ok(quicly_open_stream(f.client, &stream, 0) == 0 && quicly_streambuf_egress_write(stream, "bounded", 7) == 0);
        ptls_iovec_t sym = ptls_iovec_init("symbol", 6);
        quicly_send_datagram_frames(f.client, &sym, 1);
        f.client->path_spaces[1]->recovery->loss.alarm_at = quic_now;
        quicly_send_context_t s;
        struct iovec dgram;
        uint8_t buf[1500];
        test_setup_send_context(f.client, &s, &dgram, buf, sizeof(buf));
        ok(send_path_maintenance(f.client, &s) == 0 && s.num_datagrams == 1);
        uint64_t pn_after = f.client->path_spaces[1]->recovery->packet_number;
        ok(send_path_maintenance(f.client, &s) == 0 && f.client->path_spaces[1]->recovery->packet_number == pn_after);
        ok(f.client->egress.datagram_frame_payloads.count == 1);
        clear_datagram_frame_payloads(f.client);
        unlock_now(f.client);

        f.client_policy.eligible = 2;
        quicly_path_space_t *ps = f.client->path_spaces[1];
        uint32_t cwnd = ps->recovery->cc.cwnd;
        ps->recovery->cc.cwnd = 0;
        ok(custom_recovery_transmit(f.client, f.server, 0, 1) == 0 && quicly_get_first_timeout(f.client) > quic_now);
        ps->recovery->cc.cwnd = cwnd;
        ps->recovery->pacer->at = quic_now;
        ps->recovery->pacer->bytes_sent = (size_t)calc_pacer_send_rate(ps) * 100 + 20 * ps->recovery->max_udp_payload_size;
        ok(custom_recovery_transmit(f.client, f.server, 0, 1) == 0 && quicly_get_first_timeout(f.client) > quic_now);
        ps->recovery->loss.alarm_at = quic_now;
        ok(custom_recovery_transmit(f.client, f.server, 0, 1) == 1 && multipath_received_length(f.server, stream->stream_id) == 0);

        f.server_policy.eligible = 2;
        struct st_quicly_conn_path_t *srv_path = get_path(f.server, 1);
        srv_path->path_challenge.send_at = quic_now + 1000;
        srv_path->path_challenge.address_validated = 0;
        srv_path->bytes_received = 1;
        srv_path->bytes_sent = quic_ctx.pre_validation_amplification_limit;
        f.server->path_spaces[1]->recovery->loss.alarm_at = quic_now;
        ok(custom_recovery_transmit(f.server, f.client, 0, 1) == 0 && quicly_get_first_timeout(f.server) > quic_now);
        srv_path->bytes_received += 1500;
        f.server->path_spaces[1]->recovery->loss.alarm_at = quic_now;
        ok(custom_recovery_transmit(f.server, f.client, 0, 1) == 1);

        /* path 0 PATH_RESPONSE under cwnd == 0; then 0-socket closing finishes in bounded steps */
        f.client_policy.eligible = 3;
        uint32_t primary_cwnd = f.client->path_spaces[0]->recovery->cc.cwnd;
        f.client->path_spaces[0]->recovery->cc.cwnd = 0;
        get_path(f.client, 0)->path_response.send_ = 1;
        recalc_send_probe_at(f.client);
        custom_recovery_transmit(f.client, f.server, 0, 1);
        ok(get_path(f.client, 0)->path_response.send_);
        f.client->path_spaces[0]->recovery->cc.cwnd = primary_cwnd;
        ok(custom_recovery_transmit(f.client, f.server, 0, 1) == 1 && !get_path(f.client, 0)->path_response.send_);

        f.client_policy.eligible = 0;
        ok(quicly_close(f.client, 0, "test") == 0);
        int64_t next = quicly_get_first_timeout(f.client);
        ok(next > quic_now);
        quic_now = next;
        quicly_address_t r_a, l_a;
        size_t cnt = 1;
        ok(quicly_send(f.client, &r_a, &l_a, &dgram, &cnt, buf, sizeof(buf)) == QUICLY_ERROR_FREE_CONNECTION);
        custom_recovery_free(&f);
        quic_ctx = saved_ctx;

        /* single-path handshake timeout with 0 eligible sockets */
        int64_t saved_now = quic_now;
        custom_recovery_policy_t sp_pol = {.eligible = 0};
        quic_ctx.path_scheduler = &custom_recovery_scheduler;
        quicly_conn_t *sp_client;
        ok(quicly_connect(&sp_client, &quic_ctx, "example.com", &fake_address.sa, NULL, new_master_id(), ptls_iovec_init(NULL, 0),
                          NULL, NULL, NULL) == 0);
        *quicly_get_data(sp_client) = &sp_pol;
        next = quicly_get_first_timeout(sp_client);
        ok(next > quic_now && next != INT64_MAX);
        quic_now = next;
        cnt = 1;
        ok(quicly_send(sp_client, &r_a, &l_a, &dgram, &cnt, buf, sizeof(buf)) == QUICLY_ERROR_FREE_CONNECTION);
        quicly_free(sp_client);
        quic_ctx = saved_ctx;
        quic_now = saved_now;
    }

    /* short validation -> fresh-nonce full-MTU validation, small NAT rebinding, retry limit, and failed candidate non-promotion */
    {
        custom_recovery_fixture_t f;
        custom_recovery_setup(&f);
        f.server_policy.eligible = 2;
        struct st_quicly_conn_path_t *path = get_path(f.server, 1);
        path->path_challenge.send_at = quic_now;
        path->path_challenge.address_validated = path->path_challenge.sent_full_size = 0;
        path->path_challenge.num_sent = 0;
        path->validated = 0;
        path->probe_only = 1;
        path->bytes_received = 100;
        path->bytes_sent = 0;
        recalc_send_probe_at(f.server);
        uint8_t short_nonce[QUICLY_PATH_CHALLENGE_DATA_LEN];
        memcpy(short_nonce, path->path_challenge.data, sizeof(short_nonce));
        ok(custom_recovery_transmit(f.server, f.client, 0, 16) == 1 && !path->path_challenge.sent_full_size);
        ok(custom_recovery_transmit(f.client, f.server, 0, 1) == 1 && path->path_challenge.address_validated && path->probe_only);
        ok(memcmp(short_nonce, path->path_challenge.data, sizeof(short_nonce)) != 0);
        ok(custom_recovery_transmit(f.server, f.client, 0, 1) == 1 && path->path_challenge.sent_full_size);
        multipath_progress_deliver_response(f.server, 1, short_nonce);
        ok(path->probe_only);
        ok(custom_recovery_transmit(f.client, f.server, 0, 1) == 1 && !path->probe_only && path->validated);
        custom_recovery_free(&f);

        /* small NAT rebinding on server */
        custom_recovery_setup(&f);
        ok(f.client->path_spaces[1]->recovery->max_udp_payload_size == QUICLY_MIN_CLIENT_INITIAL_SIZE &&
           f.client->path_spaces[1]->recovery->loss.rtt.latest > 0);
        multipath_run(f.client, f.server, 30, -1, -1);
        f.client_policy.eligible = 2;
        f.server_policy.eligible = UINT_MAX;
        quicly_stream_t *stream;
        ok(quicly_open_stream(f.client, &stream, 0) == 0 && quicly_streambuf_egress_write(stream, "rebind", 6) == 0);
        size_t received = multipath_progress_nat_transmit(&f, 1);
        ok(received != 0 && received < 400);
        size_t idx = SIZE_MAX;
        for (size_t i = 0; i < QUICLY_MAX_PATH_INDICES; ++i)
            if (get_path(f.server, i) != NULL && get_path(f.server, i)->address.remote.sin.sin_port == htons(20001))
                idx = i;
        ok(idx != SIZE_MAX);
        struct st_quicly_conn_path_t *rebound = get_path(f.server, idx);
        /* non-probing frame clears probe_only without promoting until validated */
        ok(!rebound->probe_only && !rebound->validated && get_path(f.server, 1) != rebound);
        for (size_t i = 0; i < 100 && get_path(f.server, 1) != rebound; ++i) {
            ++quic_now;
            multipath_progress_nat_transmit(&f, 0);
            multipath_progress_nat_transmit(&f, 1);
        }
        ok(get_path(f.server, 1) == rebound && multipath_received_length(f.server, stream->stream_id) == 6);

        /* candidate validation failure under 1-packet amplification limit expires cleanly without replacing working address */
        struct st_quicly_conn_path_t *working = get_path(f.server, 0);
        struct sockaddr_in dead_peer = loopback_addr(31337);
        size_t dead_cand;
        lock_now(f.server, 1);
        ok(open_path(f.server, &dead_cand, 0, (struct sockaddr *)&dead_peer, &fake_address.sa) == 0);
        unlock_now(f.server);
        struct st_quicly_conn_path_t *dead_path = get_path(f.server, dead_cand);
        dead_path->bytes_received = 1200;
        quicly_address_t dst, src;
        struct iovec pkt;
        uint8_t buf[1500];
        for (size_t i = 0; i <= quic_ctx.max_probe_packets; ++i) {
            if (dead_path->path_challenge.send_at > quic_now)
                quic_now = dead_path->path_challenge.send_at;
            size_t cnt = 1;
            ok(quicly_send(f.server, &dst, &src, &pkt, &cnt, buf, sizeof(buf)) == 0);
            ok(dead_path->bytes_sent <= 3 * dead_path->bytes_received);
        }
        if (dead_path->path_challenge.send_at > quic_now)
            quic_now = dead_path->path_challenge.send_at;
        size_t cnt = 1;
        ok(quicly_send(f.server, &dst, &src, &pkt, &cnt, buf, sizeof(buf)) == 0 && dead_path->abandoned);
        uint8_t ping = QUICLY_FRAME_TYPE_PING;
        ok(send_raw_1rtt_frame(f.client, f.server, 0, &fake_address.sa, (struct sockaddr *)&dead_peer, &ping, 1) == 0);
        ok(get_path(f.server, 0) == working && !working->abandoned);

        /* old DCID is retired on candidate promotion */
        size_t c_cand = encode_flat_path_index(1, 1);
        lock_now(f.client, 0);
        ok(new_path(f.client, c_cand, 1, (struct sockaddr *)&dead_peer, &fake_address.sa) == 0);
        struct st_quicly_conn_path_t *cp = get_path(f.client, c_cand);
        cp->path_challenge.sent_full_size = 1;
        cp->path_challenge.num_sent = 1;
        multipath_progress_deliver_response(f.client, c_cand, cp->path_challenge.data);
        ok(cp->validated && cp->probe_only && !quicly_is_path_available(f.client, c_cand));
        size_t retired_before = f.client->path_spaces[1]->remote_cid_set.retired.count;
        cp->probe_only = 0;
        ok(promote_path(f.client, c_cand) == 0);
        unlock_now(f.client);
        ok(f.client->path_spaces[1]->remote_cid_set.retired.count == retired_before + 1);

        /* path_id == 255 resolves in local_cid_path_map; out-of-order CID retirement keeps next_expected_cid_seq monotonic;
         * client ignores unsolicited server src_addr; server omits PING on path-0 candidate PATH_RESPONSE */
        if (f.server->path_spaces[2] != NULL) {
            free_path_space(f.server->path_spaces[2]);
            f.server->path_spaces[2] = NULL;
        }
        f.server->super.local.max_path_id = QUICLY_MAX_PATH_ID;
        f.server->super.remote.max_path_id = QUICLY_MAX_PATH_ID;
        lock_now(f.server, 0);
        size_t map_capacity = f.server->local_cid_path_map_capacity;
        ok(map_capacity == 16);
        uint8_t old_tag = f.server->path_spaces[0]->local_cid_set.cids[0].cid_tag;
        f.server->cid_tag_alloc.next_tag = (uint8_t)(map_capacity + 1);
        ok(alloc_path_space(f.server, 2, QUICLY_MAX_PATH_ID) == 0);
        ok(f.server->local_cid_path_map_capacity == 2 * map_capacity);
        uint32_t resolved_pid = UINT32_MAX;
        quicly_decoded_packet_t fake_pkt = {0};
        fake_pkt.cid.dest.plaintext.path_id = old_tag;
        ok(resolve_local_cid_path_id(f.server, &fake_pkt, &resolved_pid) && resolved_pid == 0);
        fake_pkt.cid.dest.plaintext.path_id = (uint8_t)map_capacity;
        ok(!resolve_local_cid_path_id(f.server, &fake_pkt, &resolved_pid));
        fake_pkt.cid.dest.plaintext.path_id = f.server->path_spaces[2]->local_cid_set.cids[0].cid_tag;
        ok(resolve_local_cid_path_id(f.server, &fake_pkt, &resolved_pid) && resolved_pid == QUICLY_MAX_PATH_ID);

        uint8_t c2_bytes[8] = {7, 7, 7, 7, 7, 7, 7, 2}, srt2[16] = {2};
        quicly_new_connection_id_frame_t ncid2 = {
            .sequence = 2, .retire_prior_to = 0, .cid = ptls_iovec_init(c2_bytes, 8), .stateless_reset_token = srt2};
        ok(register_remote_cid(f.server, f.server->path_spaces[2], &ncid2) == 0);
        ok(quicly_remote_cid_unregister(&f.server->path_spaces[2]->remote_cid_set, 2) == 0);
        schedule_path_cids_blocked(f.server, f.server->path_spaces[2]);
        ok(f.server->path_spaces[2]->path_cids_blocked.sequence == 3);
        unlock_now(f.server);

        /* client rejects short-header packet from unsolicited server address */
        struct sockaddr_in rogue_srv = loopback_addr(44444);
        ok(send_raw_1rtt_frame(f.server, f.client, 0, &fake_address.sa, (struct sockaddr *)&rogue_srv, &ping, 1) ==
           QUICLY_ERROR_PACKET_IGNORED);

        /* server PATH_RESPONSE on a path-0 candidate tuple must not append PING */
        uint8_t p0_srt[16] = {9};
        deliver_multipath_cid(f.client, f.server, 0, 0, QUICLY_MP_LOCAL_CID_LIMIT, 1, p0_srt);
        size_t p0_cand = encode_flat_path_index(0, 1);
        lock_now(f.server, 0);
        if (get_path(f.server, p0_cand) != NULL)
            destroy_path_state(f.server, p0_cand);
        ok(new_path(f.server, p0_cand, 0, (struct sockaddr *)&rogue_srv, &fake_address.sa) == 0);
        get_path(f.server, p0_cand)->bytes_received = 5000;
        get_path(f.server, p0_cand)->path_challenge.send_at = INT64_MAX;
        get_path(f.server, p0_cand)->path_response.send_ = 1;
        recalc_send_probe_at(f.server);
        unlock_now(f.server);
        uint64_t srv_pings_before = f.server->super.stats.num_frames_sent.ping;
        f.server_policy.eligible = 1u << p0_cand;
        cnt = 1;
        ok(quicly_send(f.server, &dst, &src, &pkt, &cnt, buf, sizeof(buf)) == 0 && cnt == 1);
        ok(f.server->super.stats.num_frames_sent.ping == srv_pings_before);

        /* unvalidated replacement cannot allow abandoning working path; MTU-oversized DATAGRAM drops without PADDING-only
         * in-flight; custom can_send_data backup override wakes timeout & sends; slot-0 CID retirement allows rebinding;
         * closing on secondary path emits only short-header 1-RTT packet and ignores expired open-state idle_timeout */
        get_path(f.client, 1)->probe_only = 1;
        ok(quicly_abandon_path(f.client, 0, 0) == QUICLY_ERROR_PACKET_IGNORED && !get_path(f.client, 0)->abandoned);
        get_path(f.client, 1)->probe_only = 0;

        /* emit non-empty DATAGRAM payload + drop MTU-oversized payload without in-flight PADDING */
        f.client->egress.pending_flows = 0;
        f.client->path_spaces[0]->recovery->pn_space->send_ack_at = INT64_MAX;
        f.client->path_spaces[0]->recovery->loss.alarm_at = INT64_MAX;
        f.client->path_spaces[1]->recovery->pn_space->send_ack_at = INT64_MAX;
        f.client->path_spaces[1]->recovery->loss.alarm_at = INT64_MAX;
        f.client->super.remote.transport_params.max_datagram_frame_size = 2000;
        ptls_iovec_t dgs[1] = {ptls_iovec_init("hi", 2)};
        uint8_t mtu_over_bytes[1250] = {0};
        ptls_iovec_t mtu_over = ptls_iovec_init(mtu_over_bytes, sizeof(mtu_over_bytes));
        quicly_send_datagram_frames(f.client, dgs, 1);
        quicly_send_datagram_frames(f.client, &mtu_over, 1);
        cnt = 1;
        uint64_t dgs_before_empty = f.client->super.stats.num_frames_sent.datagram;
        ok(quicly_send(f.client, &dst, &src, &pkt, &cnt, buf, sizeof(buf)) == 0 && cnt == 1 &&
           f.client->super.stats.num_frames_sent.datagram == dgs_before_empty + 1 &&
           f.client->egress.datagram_frame_payloads.count == 0);
        ok(!quicly_has_pending_stream_data(f.server));
        quicly_stream_t *bstream;
        ok(quicly_open_stream(f.client, &bstream, 0) == 0 && quicly_streambuf_egress_write(bstream, "bk", 2) == 0);
        ok(quicly_has_pending_stream_data(f.client));
        quicly_context_t *orig_cctx = f.client->super.ctx, bctx = *orig_cctx;
        quicly_path_scheduler_t bsched = quicly_default_path_scheduler;
        bsched.can_send_data = backup_only_can_send_data;
        bctx.path_scheduler = &bsched;
        f.client->super.ctx = &bctx;
        ok(quicly_get_first_timeout(f.client) <= quic_now);
        cnt = 1;
        ok(quicly_send(f.client, &dst, &src, &pkt, &cnt, buf, sizeof(buf)) == 0 && cnt == 1 &&
           dst.sin.sin_port == get_path(f.client, 1)->address.remote.sin.sin_port);
        f.client->super.ctx = orig_cctx;

        f.server->path_spaces[1]->local_cid_set.cids[0].state = QUICLY_LOCAL_CID_STATE_IDLE;
        size_t reb_cand;
        struct sockaddr_in reb_peer = loopback_addr(45555);
        lock_now(f.server, 1);
        ok(open_path(f.server, &reb_cand, 1, (struct sockaddr *)&reb_peer, &fake_address.sa) == 0);
        destroy_path_state(f.server, reb_cand);
        unlock_now(f.server);

        f.client_policy.eligible = 3;

        /* rotated high DCID sequence number lookup */
        uint64_t saved_dcid_seq = get_path(f.client, 0)->dcid;
        uint64_t saved_slot_seq = f.client->path_spaces[0]->remote_cid_set.cids[0].sequence;
        f.client->path_spaces[0]->remote_cid_set.cids[0].sequence =
            PTLS_ELEMENTSOF(f.client->path_spaces[0]->remote_cid_set.cids) + 5;
        get_path(f.client, 0)->dcid = f.client->path_spaces[0]->remote_cid_set.cids[0].sequence;
        ok(get_dcid(f.client, 0) == &f.client->path_spaces[0]->remote_cid_set.cids[0].cid);
        f.client->path_spaces[0]->remote_cid_set.cids[0].sequence = saved_slot_seq;
        get_path(f.client, 0)->dcid = saved_dcid_seq;

        /* retiring path zero's final CID on another active path succeeds after tag exhaustion, while connection-last fails */
        f.server->cid_tag_alloc.next_tag = QUICLY_MAX_PATH_ID;
        size_t p0_sz = quicly_local_cid_get_size(&f.server->path_spaces[0]->local_cid_set);
        while (path_space_has_local_cid(f.server->path_spaces[0])) {
            uint64_t seq = UINT64_MAX;
            for (size_t ci = 0; ci < p0_sz; ++ci) {
                if (f.server->path_spaces[0]->local_cid_set.cids[ci].state != QUICLY_LOCAL_CID_STATE_IDLE) {
                    seq = f.server->path_spaces[0]->local_cid_set.cids[ci].sequence;
                    break;
                }
            }
            assert(seq != UINT64_MAX);
            uint8_t rcid_buf[16];
            size_t rcid_len = (size_t)(quicly_encode_retire_connection_id_frame(rcid_buf, seq) - rcid_buf);
            ok(send_raw_1rtt_frame(f.client, f.server, 1, &get_path(f.server, 1)->address.local.sa,
                                   &get_path(f.client, 1)->address.local.sa, rcid_buf, rcid_len) == 0);
        }
        ok(quicly_get_state(f.server) == QUICLY_STATE_CONNECTED && !path_space_has_local_cid(f.server->path_spaces[0]));
        size_t p1_sz = quicly_local_cid_get_size(&f.server->path_spaces[1]->local_cid_set);
        struct st_quicly_handle_payload_state_t dummy_st = {0};
        while (1) {
            size_t p1_active = 0;
            uint64_t victim_seq = UINT64_MAX;
            for (size_t ci = 0; ci < p1_sz; ++ci) {
                if (f.server->path_spaces[1]->local_cid_set.cids[ci].state != QUICLY_LOCAL_CID_STATE_IDLE) {
                    victim_seq = f.server->path_spaces[1]->local_cid_set.cids[ci].sequence;
                    ++p1_active;
                }
            }
            if (p1_active <= 1) {
                ok(p1_active == 1 && victim_seq != UINT64_MAX);
                ok(retire_local_cid(f.server, &dummy_st, f.server->path_spaces[1], victim_seq) ==
                   QUICLY_TRANSPORT_ERROR_PROTOCOL_VIOLATION);
                break;
            }
            ok(retire_local_cid(f.server, &dummy_st, f.server->path_spaces[1], victim_seq) == 0);
        }

        f.server_policy.eligible = 3;
        f.server->super.remote.address_validation.validated = 0;
        get_path(f.server, 0)->path_challenge.address_validated = 0;
        get_path(f.server, 0)->bytes_received = 100;
        get_path(f.server, 0)->bytes_sent = 0;
        ok(quicly_close(f.server, 0, "bye") == 0);
        f.server->idle_timeout.at = quic_now - 1;
        cnt = 1;
        ok(quicly_send(f.server, &dst, &src, &pkt, &cnt, buf, sizeof(buf)) == 0 && cnt == 1 &&
           dst.sin.sin_port == get_path(f.server, 1)->address.remote.sin.sin_port && !QUICLY_PACKET_IS_LONG_HEADER(buf[0]));
        custom_recovery_free(&f);
    }
}

struct st_test_foreach_path_ctx_t {
    uint32_t seen_ids[QUICLY_MAX_PATHS];
    size_t count;
    size_t stop_after;
};

static int64_t collect_foreach_path_cb(void *_ctx, const quicly_path_stats_t *st)
{
    struct st_test_foreach_path_ctx_t *ctx = _ctx;
    ctx->seen_ids[ctx->count++] = st->path_id;
    return ctx->stop_after != 0 && ctx->count >= ctx->stop_after ? 42 : 0;
}

struct st_test_issued_cid_t {
    uint32_t path_id;
    uint64_t sequence;
    quicly_cid_t cid;
    uint8_t srt[QUICLY_STATELESS_RESET_TOKEN_LEN];
};

static void record_unique_issuance(struct st_test_issued_cid_t *seen, size_t *count, size_t cap, uint32_t path_id,
                                   const quicly_local_cid_t *lc, int *collision)
{
    for (size_t i = 0; i < *count; ++i) {
        if (seen[i].path_id == path_id && seen[i].sequence == lc->sequence) {
            if (seen[i].cid.len != lc->cid.len || memcmp(seen[i].cid.cid, lc->cid.cid, lc->cid.len) != 0 ||
                memcmp(seen[i].srt, lc->stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN) != 0)
                *collision = 1;
            return;
        }
        if ((seen[i].cid.len == lc->cid.len && memcmp(seen[i].cid.cid, lc->cid.cid, lc->cid.len) == 0) ||
            memcmp(seen[i].srt, lc->stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN) == 0) {
            *collision = 1;
            return;
        }
    }
    assert(*count < cap);
    seen[*count] = (struct st_test_issued_cid_t){
        .path_id = path_id,
        .sequence = lc->sequence,
        .cid = lc->cid,
    };
    memcpy(seen[*count].srt, lc->stateless_reset_token, QUICLY_STATELESS_RESET_TOKEN_LEN);
    ++(*count);
}

static void legacy_custom_encrypt_cid(quicly_cid_encryptor_t *self, quicly_cid_t *encrypted, void *stateless_reset_token,
                                      const quicly_cid_plaintext_t *plaintext)
{
    (void)self;
    memset(encrypted->cid, 0, 8);
    quicly_encode32(encrypted->cid, plaintext->master_id);
    quicly_encode32(encrypted->cid + 4, (plaintext->thread_id << 8) | plaintext->path_id);
    encrypted->len = 8;
    if (stateless_reset_token != NULL)
        memset(stateless_reset_token, plaintext->path_id, QUICLY_STATELESS_RESET_TOKEN_LEN);
}

/* legacy custom decrypt_cid intentionally leaves plaintext->cid_gen untouched */
static size_t legacy_custom_decrypt_cid(quicly_cid_encryptor_t *self, quicly_cid_plaintext_t *plaintext, const void *encrypted,
                                        size_t len)
{
    (void)self;
    const uint8_t *p = encrypted;
    if (len != 0 && len != 8)
        return SIZE_MAX;
    plaintext->node_id = 0;
    plaintext->master_id = quicly_decode32(&p);
    plaintext->thread_id = quicly_decode24(&p);
    plaintext->path_id = *p++;
    return 8;
}

static int legacy_custom_generate_srt(quicly_cid_encryptor_t *self, void *token, const void *cid)
{
    (void)self;
    memset(token, ((const uint8_t *)cid)[7], QUICLY_STATELESS_RESET_TOKEN_LEN);
    return 1;
}

static quicly_cid_encryptor_t legacy_custom_encryptor = {legacy_custom_encrypt_cid, legacy_custom_decrypt_cid,
                                                         legacy_custom_generate_srt};

static void test_multipath_scaling_and_churn(void)
{
    int64_t saved_now = quic_now;
    quicly_context_t saved_ctx = quic_ctx;
    static const char key[] = "0123456789abcdef";

    /* 16-byte default encryptor preserves full 64-bit node_id; 19-byte QUICLB preserves 64-bit node_id + 24-bit cid_gen */
    {
        quicly_cid_encryptor_t *def16 = quicly_new_default_cid_encryptor(
            &ptls_openssl_aes128ecb, &ptls_openssl_aes128ecb, &ptls_openssl_sha256, ptls_iovec_init(key, sizeof(key) - 1));
        ok(def16 != NULL && def16->cid_gen_bits == 0);
        quicly_cid_plaintext_t in_pt = {
            .node_id = 0xfedcba9876543210ULL, .master_id = 0x13579bdfU, .thread_id = 0x2468acU, .path_id = 42, .cid_gen = 99};
        quicly_cid_plaintext_t out_pt = {0};
        quicly_cid_t wire = {0};
        uint8_t srt_a[16], srt_b[16];
        def16->encrypt_cid(def16, &wire, srt_a, &in_pt);
        ok(wire.len == 16 && def16->decrypt_cid(def16, &out_pt, wire.cid, wire.len) == 16);
        ok(out_pt.node_id == 0xfedcba9876543210ULL && out_pt.master_id == 0x13579bdfU && out_pt.thread_id == 0x2468acU &&
           out_pt.path_id == 42 && out_pt.cid_gen == 0);
        quicly_free_default_cid_encryptor(def16);

        quicly_cid_encryptor_t *mp19 = quicly_new_cid_encryptor(&ptls_openssl_quiclb, &ptls_openssl_aes128ecb, &ptls_openssl_sha256,
                                                                ptls_iovec_init(key, sizeof(key) - 1), 19);
        ok(mp19 != NULL && mp19->cid_gen_bits == 24);
        in_pt.cid_gen = 0xabcdefU;
        mp19->encrypt_cid(mp19, &wire, srt_a, &in_pt);
        ok(wire.len == 19 && mp19->decrypt_cid(mp19, &out_pt, wire.cid, 0) == 19);
        ok(out_pt.node_id == 0xfedcba9876543210ULL && out_pt.master_id == 0x13579bdfU && out_pt.thread_id == 0x2468acU &&
           out_pt.path_id == 42 && out_pt.cid_gen == 0xabcdefU);
        in_pt.cid_gen = 0xabcdeeU;
        quicly_cid_t wire_b = {0};
        mp19->encrypt_cid(mp19, &wire_b, srt_b, &in_pt);
        ok(memcmp(wire.cid, wire_b.cid, 19) != 0 && memcmp(srt_a, srt_b, 16) != 0);
        quicly_free_default_cid_encryptor(mp19);
    }

    /* custom CID decoder that omits cid_gen still decodes with cid_gen == 0 from uninitialized packet storage */
    {
        quic_ctx.transport_params.initial_max_path_id = 1;
        quic_ctx.cid_encryptor = &legacy_custom_encryptor;
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        get_path(client, 0)->address.local = get_path(client, 0)->address.remote = fake_address;
        get_path(server, 0)->address.local = get_path(server, 0)->address.remote = fake_address;
        open_multipath_test_path(client);
        multipath_run(client, server, 15, -1, -1);

        struct iovec raw;
        uint8_t pktbuf[1500], ping = QUICLY_FRAME_TYPE_PING;
        build_raw_1rtt_frame_packet(client, 1, &ping, 1, &raw, pktbuf, sizeof(pktbuf));

        quicly_decoded_packet_t dirty_pkt;
        memset(&dirty_pkt, 0x55, sizeof(dirty_pkt));
        size_t off = 0;
        ok(quicly_decode_packet(&quic_ctx, &dirty_pkt, raw.iov_base, raw.iov_len, &off) != SIZE_MAX);
        ok(dirty_pkt.cid.dest.plaintext.cid_gen == 0);
        uint32_t resolved_pid = UINT32_MAX;
        ok(resolve_local_cid_path_id(server, &dirty_pkt, &resolved_pid) && resolved_pid == 1);

        quicly_free(client);
        quicly_free(server);
        quic_ctx = saved_ctx;
    }

    /* decoupled limits: multipath targets 2 issued CIDs on open paths and 1 on unopened, while accepting 4 remote CIDs */
    {
        quic_ctx.transport_params.initial_max_path_id = 3;
        quic_ctx.cid_encryptor = quicly_new_cid_encryptor(&ptls_openssl_quiclb, &ptls_openssl_aes128ecb, &ptls_openssl_sha256,
                                                          ptls_iovec_init(key, sizeof(key) - 1), 12);
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        get_path(client, 0)->address.local = get_path(client, 0)->address.remote = fake_address;
        get_path(server, 0)->address.local = get_path(server, 0)->address.remote = fake_address;

        ok(quicly_local_cid_get_size(&client->path_spaces[0]->local_cid_set) == QUICLY_MP_LOCAL_CID_LIMIT);
        ok(quicly_local_cid_get_size(&server->path_spaces[0]->local_cid_set) == QUICLY_MP_LOCAL_CID_LIMIT);
        ok(quicly_local_cid_get_size(&server->path_spaces[1]->local_cid_set) == 1);

        /* client advertised QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT in ClientHello, so it still accepts 4 CIDs on path 1 */
        for (uint64_t seq = 1; seq < QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT; ++seq) {
            uint8_t srt[16];
            memset(srt, (int)(0x30 + seq), sizeof(srt));
            deliver_multipath_cid(server, client, 0, 1, seq, 0, srt);
        }
        ok(quicly_get_state(client) == QUICLY_STATE_CONNECTED);

        open_multipath_test_path(client);
        multipath_run(client, server, 20, -1, -1);
        ok(quicly_is_path_available(client, 1) && quicly_is_path_available(server, 1));
        ok(quicly_local_cid_get_size(&client->path_spaces[1]->local_cid_set) == QUICLY_MP_LOCAL_CID_LIMIT);
        ok(quicly_local_cid_get_size(&server->path_spaces[1]->local_cid_set) == QUICLY_MP_LOCAL_CID_LIMIT);

        /* quicly_foreach_path visits active primary paths and honors non-zero early exit */
        struct st_test_foreach_path_ctx_t iter = {0};
        ok(quicly_foreach_path(client, &iter, collect_foreach_path_cb) == 0);
        ok(iter.count == 2 && iter.seen_ids[0] == 0 && iter.seen_ids[1] == 1);
        iter = (struct st_test_foreach_path_ctx_t){.stop_after = 1};
        ok(quicly_foreach_path(client, &iter, collect_foreach_path_cb) == 42 && iter.count == 1);

        free_multipath_regression_peers(client, server, saved_ctx);
    }

    /* long-lived path & CID churn past 255 tags and past path_id == 255 with unique wire CIDs and stale-gen rejection */
    {
        const uint32_t num_rounds = 270;
        quic_ctx.transport_params.initial_max_path_id = 2;
        quic_ctx.cid_encryptor = quicly_new_cid_encryptor(&ptls_openssl_quiclb, &ptls_openssl_aes128ecb, &ptls_openssl_sha256,
                                                          ptls_iovec_init(key, sizeof(key) - 1), 12);
        quicly_conn_t *client, *server;
        test_setup_connected_peers(&client, &server);
        get_path(client, 0)->address.local = get_path(client, 0)->address.remote = fake_address;
        get_path(server, 0)->address.local = get_path(server, 0)->address.remote = fake_address;

        size_t per_ps_slots = PTLS_ELEMENTSOF(server->path_spaces[0]->local_cid_set.cids);
        size_t seen_cap = ((size_t)QUICLY_MAX_PATH_SPACES + num_rounds) * per_ps_slots;
        struct st_test_issued_cid_t *seen = malloc(seen_cap * sizeof(*seen));
        assert(seen != NULL);
        size_t seen_count = 0;
        int collision = 0;

        for (size_t s = 0; s < QUICLY_MAX_PATH_SPACES; ++s) {
            if (server->path_spaces[s] == NULL)
                continue;
            for (size_t i = 0; i < per_ps_slots; ++i) {
                const quicly_local_cid_t *lc = &server->path_spaces[s]->local_cid_set.cids[i];
                if (lc->state != QUICLY_LOCAL_CID_STATE_IDLE)
                    record_unique_issuance(seen, &seen_count, seen_cap, server->path_spaces[s]->path_id, lc, &collision);
            }
        }

        quicly_cid_t stale_wire_cid = {0};
        uint8_t stale_tag = QUICLY_MAX_PATH_ID;
        int captured_stale = 0;

        for (uint32_t round = 1; round <= num_rounds; ++round) {
            struct sockaddr_in remote = loopback_addr((uint16_t)(12000 + (round % 1000)));
            struct sockaddr_in local = loopback_addr((uint16_t)(22000 + (round % 1000)));
            ok(quicly_open_path(client, (struct sockaddr *)&remote, (struct sockaddr *)&local) == 0);
            multipath_run(client, server, 12, -1, -1);

            quicly_path_space_t *sps = find_path_space_by_id(server, round);
            assert(sps != NULL);
            for (size_t i = 0; i < per_ps_slots; ++i) {
                const quicly_local_cid_t *lc = &sps->local_cid_set.cids[i];
                if (lc->state != QUICLY_LOCAL_CID_STATE_IDLE) {
                    record_unique_issuance(seen, &seen_count, seen_cap, sps->path_id, lc, &collision);
                    if (!captured_stale && round == 1 && lc->sequence == 0) {
                        stale_wire_cid = lc->cid;
                        stale_tag = lc->cid_tag;
                        captured_stale = 1;
                    }
                }
            }

            ok(quicly_abandon_path(client, round, 0) == 0);
            multipath_run(client, server, 8, -1, -1);
            quic_now += 5000;
            multipath_run(client, server, 6, -1, -1);
        }

        ok(!collision && seen_count > 500);
        ok(server->super.local.max_path_id > QUICLY_MAX_PATH_ID && client->super.local.max_path_id > QUICLY_MAX_PATH_ID);
        ok(server->abandoned_paths.num_ranges == 1 && server->abandoned_paths.ranges[0].start == 1 &&
           server->abandoned_paths.ranges[0].end == num_rounds + 1);

        /* verify recycled slot now has cid_gen > 0 and rejects a packet decrypted from round 1's stale CID */
        ok(captured_stale && stale_tag < server->local_cid_path_map_capacity && server->local_cid_path_map[stale_tag].cid_gen > 0);
        quicly_decoded_packet_t stale_pkt = {0};
        ok(quic_ctx.cid_encryptor->decrypt_cid(quic_ctx.cid_encryptor, &stale_pkt.cid.dest.plaintext, stale_wire_cid.cid,
                                               stale_wire_cid.len) == stale_wire_cid.len);
        ok(stale_pkt.cid.dest.plaintext.path_id == stale_tag && stale_pkt.cid.dest.plaintext.cid_gen == 0);
        uint32_t resolved = UINT32_MAX;
        ok(!resolve_local_cid_path_id(server, &stale_pkt, &resolved));

        /* verify 32-bit boundary path_id == QUICLY_MAX_MP_PATH_ID (UINT32_MAX) */
        server->super.local.max_path_id = QUICLY_MAX_MP_PATH_ID;
        server->super.remote.max_path_id = QUICLY_MAX_MP_PATH_ID;
        size_t free_slot = find_free_path_space_slot(server);
        assert(free_slot != SIZE_MAX);
        lock_now(server, 0);
        ok(alloc_path_space(server, free_slot, QUICLY_MAX_MP_PATH_ID) == 0);
        quicly_decoded_packet_t max_pkt = {0};
        const quicly_local_cid_t *max_lc = &server->path_spaces[free_slot]->local_cid_set.cids[0];
        max_pkt.cid.dest.plaintext.path_id = max_lc->cid_tag;
        max_pkt.cid.dest.plaintext.cid_gen = max_lc->cid_gen;
        ok(resolve_local_cid_path_id(server, &max_pkt, &resolved) && resolved == QUICLY_MAX_MP_PATH_ID);
        ok(mark_path_id_abandoned(server, QUICLY_MAX_MP_PATH_ID) == 0 && path_id_is_abandoned(server, QUICLY_MAX_MP_PATH_ID));
        unlock_now(server);

        free(seen);
        free_multipath_regression_peers(client, server, saved_ctx);
        quic_now = saved_now;
    }
}

static int abandon_emit_invoked;

static void abandon_active_path_on_send_emit(quicly_stream_t *stream, size_t off, void *dst, size_t *len, int *wrote_all)
{
    quicly_streambuf_egress_emit(stream, off, dst, len, wrote_all);
    if (!abandon_emit_invoked) {
        abandon_emit_invoked = 1;
        ok(quicly_abandon_path(stream->conn, 1, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0);
        /* duplicate abandonment and abandoning the last surviving path in the same batch must fail */
        ok(quicly_abandon_path(stream->conn, 1, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == QUICLY_ERROR_PACKET_IGNORED);
        ok(quicly_abandon_path(stream->conn, 0, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == QUICLY_ERROR_PACKET_IGNORED);
        ok(!quicly_is_path_available(stream->conn, 1));
    }
}

static int sched_abandon_after_send;

static quicly_error_t abandon_after_send_path_sched_do_send(quicly_path_scheduler_t *sched, quicly_conn_t *conn,
                                                            quicly_send_context_t *s)
{
    if (sched_abandon_after_send && quicly_is_path_available(conn, 1)) {
        sched_abandon_after_send = 0;
        size_t sent = 0;
        quicly_error_t ret = quicly_send_on_path(conn, s, 1, &sent);
        if (ret != 0)
            return ret;
        ok(sent != 0);
        /* arm a finite loss_time before abandoning to exercise the post-scheduler consistency check */
        conn->path_spaces[1]->recovery->loss.loss_time = quic_now + 10;
        ok(quicly_abandon_path(conn, 1, QUICLY_PATH_ABANDON_ERROR_UNSTABLE_OR_POOR) == 0);
        return 0;
    }
    return quicly_default_path_scheduler.do_send(&quicly_default_path_scheduler, conn, s);
}

static void reset_and_abandon_on_send_emit(quicly_stream_t *stream, size_t off, void *dst, size_t *len, int *wrote_all)
{
    *len = 0;
    *wrote_all = 1;
    quicly_reset_stream(stream, QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(7));
    if (!abandon_emit_invoked) {
        abandon_emit_invoked = 1;
        ok(quicly_abandon_path(stream->conn, 1, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0);
    }
}

static int policy_abandon_on_check;
static int policy_abandon_arm_in_sched;
static int policy_standby_path0_rejects_data;

static int abandon_in_can_send_data_cb(quicly_path_scheduler_t *sched, quicly_conn_t *conn, size_t path_index)
{
    if (policy_abandon_on_check && path_index == 1 && quicly_is_path_available(conn, 1)) {
        policy_abandon_on_check = 0;
        ok(quicly_abandon_path(conn, conn->path_spaces[path_index]->path_id, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0);
        return 0;
    }
    if (policy_standby_path0_rejects_data && path_index == 0)
        return 0;
    return 1;
}

static quicly_error_t policy_abandon_sched_do_send(quicly_path_scheduler_t *sched, quicly_conn_t *conn, quicly_send_context_t *s)
{
    if (policy_abandon_arm_in_sched && quicly_is_path_available(conn, 1)) {
        policy_abandon_arm_in_sched = 0;
        policy_abandon_on_check = 1;
    }
    size_t sent = 0;
    quicly_error_t ret = quicly_send_on_path(conn, s, 1, &sent);
    if (ret != 0 || sent != 0)
        return ret;
    return quicly_send_on_path(conn, s, 0, NULL);
}

static quicly_error_t arm_and_run_default_sched_do_send(quicly_path_scheduler_t *sched, quicly_conn_t *conn,
                                                        quicly_send_context_t *s)
{
    if (policy_abandon_arm_in_sched) {
        policy_abandon_arm_in_sched = 0;
        policy_abandon_on_check = 1;
    }
    return default_path_scheduler_do_send(sched, conn, s);
}

static int preselect_capacity_checked;

static quicly_error_t preselect_capacity_sched_do_send(quicly_path_scheduler_t *sched, quicly_conn_t *conn,
                                                       quicly_send_context_t *s)
{
    /* check capacity when s->path_index == 0 (abandoned path 0) and when s->path_index == QUICLY_MAX_PATH_INDICES */
    s->path_index = 0;
    ok(quicly_can_send_data(conn, s) == 1);
    s->path_index = QUICLY_MAX_PATH_INDICES;
    ok(quicly_can_send_data(conn, s) == 1);
    preselect_capacity_checked = 1;
    return quicly_send_on_path(conn, s, 1, NULL);
}

static void test_multipath_abandon_during_send(void)
{
    int64_t saved_now = quic_now;

    /* case 1: on_send_emit abandons the path currently constructing its packet; dead path must not strand stream data or
     * PATH_ABANDON */
    {
        quicly_conn_t *client, *server;
        quicly_context_t saved_ctx = setup_multipath_regression_peers_limit(&client, &server, 0, 2);
        open_multipath_test_path(client);
        multipath_run(client, server, 25, -1, -1);
        ok(quicly_is_path_available(client, 1));

        /* favor path 1 in min-RTT scheduling while keeping path 0 available */
        client->path_spaces[1]->recovery->loss.rtt.latest = 1.0f;
        client->path_spaces[1]->recovery->loss.rtt.smoothed = 5.0f;
        client->path_spaces[0]->recovery->loss.rtt.latest = 1.0f;
        client->path_spaces[0]->recovery->loss.rtt.smoothed = 50.0f;

        quicly_stream_t *s1, *s2;
        quicly_stream_callbacks_t cbs = stream_callbacks;
        cbs.on_send_emit = abandon_active_path_on_send_emit;
        abandon_emit_invoked = 0;

        ok(quicly_open_stream(client, &s1, 0) == 0);
        s1->callbacks = &cbs;
        ok(quicly_streambuf_egress_write(s1, "hello", 5) == 0);
        ok(quicly_streambuf_egress_shutdown(s1) == 0);

        ok(quicly_open_stream(client, &s2, 0) == 0);
        ok(quicly_streambuf_egress_write(s2, "world", 5) == 0);
        ok(quicly_streambuf_egress_shutdown(s2) == 0);

        client->super.remote.transport_params.max_datagram_frame_size = 200;
        uint8_t dg_payload[8] = {0x42};
        ptls_iovec_t dg_vec = ptls_iovec_init(dg_payload, sizeof(dg_payload));
        quicly_send_datagram_frames(client, &dg_vec, 1);

        /* build batch on path 1 and drop the returned datagram to simulate path 1 going dead */
        quicly_address_t dest, src;
        struct iovec dgrams[4];
        uint8_t buf[6000];
        size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, buf, sizeof(buf)) == 0);
        ok(abandon_emit_invoked == 1 && num_dgrams == 1 && ntohs(src.sin.sin_port) == 20000);
        /* committed DATAGRAM was emitted in the returned packet and must not remain queued for duplicate re-emission */
        ok(client->super.stats.num_frames_sent.datagram == 1 && client->egress.datagram_frame_payloads.count == 0);
        ok(client->path_spaces[1]->addrs[0]->abandoned && !client->path_spaces[1]->abandon_deferred);
        ok(client->path_spaces[1]->path_abandon.sender == QUICLY_SENDER_STATE_SEND);
        ok(client->path_spaces[1]->recovery->loss.sentmap.bytes_in_flight == 0);
        /* s2 was not pulled onto path 1 after s1 abandoned it, and s1's range was requeued by deferred teardown */
        ok(s2->sendstate.size_inflight == 0);
        ok(s1->sendstate.pending.num_ranges == 1 && s1->sendstate.pending.ranges[0].start == 0);

        /* drop all traffic on path 1; surviving path 0 must deliver PATH_ABANDON and complete both streams */
        multipath_run(client, server, 40, 20000, 10000);
        ok(client->super.stats.num_frames_sent.datagram == 1);
        ok(server->super.stats.num_frames_received.path_abandon >= 1);
        ok(quicly_sendstate_transfer_complete(&s1->sendstate));
        ok(quicly_sendstate_transfer_complete(&s2->sendstate));

        free_multipath_regression_peers(client, server, saved_ctx);
    }

    /* case 2: custom path scheduler abandons path 1 after quicly_send_on_path returns with finite loss_time */
    {
        static quicly_path_scheduler_t custom_sched = {.do_send = abandon_after_send_path_sched_do_send};
        quicly_conn_t *client, *server;
        quicly_context_t saved_ctx = setup_multipath_regression_peers_limit(&client, &server, 0, 2);
        quic_ctx.path_scheduler = &custom_sched;
        open_multipath_test_path(client);
        multipath_run(client, server, 25, -1, -1);
        ok(quicly_is_path_available(client, 1));

        quicly_stream_t *s1;
        ok(quicly_open_stream(client, &s1, 0) == 0);
        ok(quicly_streambuf_egress_write(s1, "requeue-me", 10) == 0);
        ok(quicly_streambuf_egress_shutdown(s1) == 0);

        sched_abandon_after_send = 1;
        quicly_address_t dest, src;
        struct iovec dgrams[4];
        uint8_t buf[6000];
        size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
        /* exercises assert_consistency() after post-send abandonment and drops the returned path 1 batch */
        ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, buf, sizeof(buf)) == 0);
        ok(sched_abandon_after_send == 0 && num_dgrams == 1 && ntohs(src.sin.sin_port) == 20000);
        ok(client->path_spaces[1]->recovery->loss.loss_time == INT64_MAX);
        ok(client->path_spaces[1]->recovery->loss.alarm_at == INT64_MAX);

        multipath_run(client, server, 40, 20000, 10000);
        ok(server->super.stats.num_frames_received.path_abandon >= 1);
        ok(quicly_sendstate_transfer_complete(&s1->sendstate));

        free_multipath_regression_peers(client, server, saved_ctx);
    }

    /* case 3: on_send_emit resets the stream and abandons the path on an empty newly prepared packet */
    {
        quicly_conn_t *client, *server;
        quicly_context_t saved_ctx = setup_multipath_regression_peers_limit(&client, &server, 0, 2);
        open_multipath_test_path(client);
        multipath_run(client, server, 25, -1, -1);
        ok(quicly_is_path_available(client, 1));

        client->path_spaces[1]->recovery->loss.rtt.latest = 1.0f;
        client->path_spaces[1]->recovery->loss.rtt.smoothed = 5.0f;
        client->path_spaces[0]->recovery->loss.rtt.latest = 1.0f;
        client->path_spaces[0]->recovery->loss.rtt.smoothed = 50.0f;

        quicly_stream_t *s1;
        quicly_stream_callbacks_t cbs = stream_callbacks;
        cbs.on_send_emit = reset_and_abandon_on_send_emit;
        abandon_emit_invoked = 0;

        ok(quicly_open_stream(client, &s1, 0) == 0);
        s1->callbacks = &cbs;
        ok(quicly_streambuf_egress_write(s1, "abort", 5) == 0);

        /* empty packet on path 1 is discarded cleanly and default scheduler immediately fails over to path 0 */
        quicly_address_t dest, src;
        struct iovec dgrams[4];
        uint8_t buf[6000];
        size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, buf, sizeof(buf)) == 0);
        ok(abandon_emit_invoked == 1 && num_dgrams == 1 && ntohs(src.sin.sin_port) == 0);
        ok(!quicly_sentmap_is_open(&client->path_spaces[1]->recovery->loss.sentmap));
        ok(client->path_spaces[1]->addrs[0]->abandoned);

        deliver_multipath_datagrams(server, &dest.sa, &src.sa, dgrams, num_dgrams);

        multipath_run(client, server, 40, 20000, 10000);
        ok(server->super.stats.num_frames_received.path_abandon >= 1);
        ok(server->super.stats.num_frames_received.reset_stream >= 1);
        ok(quicly_sendstate_transfer_complete(&s1->sendstate));

        free_multipath_regression_peers(client, server, saved_ctx);
    }

    /* case 4: path_scheduler->can_send_data abandons the selected path inside quicly_send_on_path */
    {
        static quicly_path_scheduler_t policy_sched = {
            .do_send = policy_abandon_sched_do_send,
            .can_send_data = abandon_in_can_send_data_cb,
        };
        quicly_conn_t *client, *server;
        quicly_context_t saved_ctx = setup_multipath_regression_peers_limit(&client, &server, 0, 2);
        quic_ctx.path_scheduler = &policy_sched;
        open_multipath_test_path(client);
        multipath_run(client, server, 25, -1, -1);
        ok(quicly_is_path_available(client, 1));

        quicly_stream_t *s1;
        ok(quicly_open_stream(client, &s1, 0) == 0);
        ok(quicly_streambuf_egress_write(s1, "fallback", 8) == 0);
        ok(quicly_streambuf_egress_shutdown(s1) == 0);

        policy_standby_path0_rejects_data = 0;
        policy_abandon_on_check = 0;
        policy_abandon_arm_in_sched = 1;
        multipath_run(client, server, 40, 20000, 10000);
        ok(policy_abandon_arm_in_sched == 0 && policy_abandon_on_check == 0);
        ok(server->super.stats.num_frames_received.path_abandon >= 1);
        ok(quicly_sendstate_transfer_complete(&s1->sendstate));

        free_multipath_regression_peers(client, server, saved_ctx);
    }

    /* case 5: quicly_can_send_data before path selection works after path 0 is abandoned or s->path_index is out of range */
    {
        static quicly_path_scheduler_t preselect_sched = {.do_send = preselect_capacity_sched_do_send};
        quicly_conn_t *client, *server;
        quicly_context_t saved_ctx = setup_multipath_regression_peers_limit(&client, &server, 0, 2);
        open_multipath_test_path(client);
        multipath_run(client, server, 25, -1, -1);
        ok(quicly_is_path_available(client, 1));

        /* abandon path 0 while path 1 remains active */
        ok(quicly_abandon_path(client, 0, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0);
        quic_ctx.path_scheduler = &preselect_sched;
        preselect_capacity_checked = 0;

        quicly_stream_t *s1;
        ok(quicly_open_stream(client, &s1, 0) == 0);
        ok(quicly_streambuf_egress_write(s1, "on-path1", 8) == 0);
        ok(quicly_streambuf_egress_shutdown(s1) == 0);

        multipath_run(client, server, 40, -1, -1);
        ok(preselect_capacity_checked == 1);
        ok(quicly_sendstate_transfer_complete(&s1->sendstate));

        free_multipath_regression_peers(client, server, saved_ctx);
    }

    /* case 6: policy callback abandoning path 1 while path 0 rejects data still reports due control work in
     * quicly_get_first_timeout and emits PATH_ABANDON via maintenance */
    {
        static quicly_path_scheduler_t default_with_policy = {
            .do_send = arm_and_run_default_sched_do_send,
            .can_send_data = abandon_in_can_send_data_cb,
        };
        quicly_conn_t *client, *server;
        quicly_context_t saved_ctx = setup_multipath_regression_peers_limit(&client, &server, 0, 3);
        quic_ctx.transport_params.max_datagram_frame_size = 1200;
        quic_ctx.receive_datagram_frame = &receive_datagram_frame;
        quicly_free(client);
        quicly_free(server);
        test_setup_connected_peers(&client, &server);
        get_path(client, 0)->address.local = get_path(client, 0)->address.remote = fake_address;
        get_path(server, 0)->address.local = get_path(server, 0)->address.remote = fake_address;
        quic_ctx.path_scheduler = &default_with_policy;
        policy_standby_path0_rejects_data = 0;
        policy_abandon_on_check = 0;
        policy_abandon_arm_in_sched = 0;
        open_multipath_test_path(client);
        struct sockaddr_in remote2 = loopback_addr(10001), local2 = loopback_addr(20001);
        ok(quicly_open_path(client, (struct sockaddr *)&remote2, (struct sockaddr *)&local2) == 0);
        multipath_run(client, server, 25, -1, -1);
        ok(quicly_is_path_available(client, 1) && quicly_is_path_available(client, 2));

        /* 6a: abandon path 1 inside quicly_get_first_timeout while path 0 rejects data */
        ptls_iovec_t dg = ptls_iovec_init("ping", 4);
        quicly_send_datagram_frames(client, &dg, 1);
        policy_standby_path0_rejects_data = 1;
        policy_abandon_on_check = 1;
        ok(quicly_get_first_timeout(client) <= quic_now);
        ok(policy_abandon_on_check == 0 && !quicly_is_path_available(client, 1));
        multipath_run(client, server, 30, 20000, 10000);
        ok(server->super.stats.num_frames_received.path_abandon >= 1);

        /* 6b: abandon path 2 inside default_path_scheduler_do_send while path 0 rejects data; trailing maintenance emits
         * PATH_ABANDON immediately */
        ok(quicly_abandon_path(client, 2, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0 || !quicly_is_path_available(client, 2));
        struct sockaddr_in remote3 = loopback_addr(10002), local3 = loopback_addr(20002);
        server->super.local.max_path_id = 4;
        client->super.remote.max_path_id = 4;
        policy_standby_path0_rejects_data = 0;
        multipath_run(client, server, 15, -1, -1);
        ok(quicly_open_path(client, (struct sockaddr *)&remote3, (struct sockaddr *)&local3) == 0);
        multipath_run(client, server, 25, -1, -1);
        size_t p3_slot = find_path_space_slot(client, find_path_space_by_id(client, 3));
        ok(p3_slot != SIZE_MAX && quicly_is_path_available(client, p3_slot));
        uint64_t prev_abandoned_rcvd = server->super.stats.num_frames_received.path_abandon;

        /* arm abandonment inside default_path_scheduler_do_send via slot 1 after reopening */
        policy_standby_path0_rejects_data = 0;
        quic_now += 5000;
        multipath_run(client, server, 5, -1, -1);
        server->super.local.max_path_id = 6;
        client->super.remote.max_path_id = 6;
        multipath_run(client, server, 10, -1, -1);
        struct sockaddr_in remote4 = loopback_addr(10003), local4 = loopback_addr(20003);
        ok(quicly_open_path(client, (struct sockaddr *)&remote4, (struct sockaddr *)&local4) == 0);
        multipath_run(client, server, 25, -1, -1);
        ok(quicly_is_path_available(client, 1));
        ok(quicly_abandon_path(client, 3, QUICLY_PATH_ABANDON_ERROR_APPLICATION) == 0);
        multipath_run(client, server, 20, -1, -1);
        prev_abandoned_rcvd = server->super.stats.num_frames_received.path_abandon;

        quicly_send_datagram_frames(client, &dg, 1);
        policy_standby_path0_rejects_data = 1;
        policy_abandon_arm_in_sched = 1;
        quicly_address_t dest, src;
        struct iovec dgrams[4];
        uint8_t buf[6000];
        size_t num_dgrams = PTLS_ELEMENTSOF(dgrams);
        ok(quicly_send(client, &dest, &src, dgrams, &num_dgrams, buf, sizeof(buf)) == 0);
        ok(policy_abandon_arm_in_sched == 0 && policy_abandon_on_check == 0);
        ok(num_dgrams == 1 && ntohs(src.sin.sin_port) == 0);
        deliver_multipath_datagrams(server, &dest.sa, &src.sa, dgrams, num_dgrams);
        ok(server->super.stats.num_frames_received.path_abandon > prev_abandoned_rcvd);

        policy_standby_path0_rejects_data = 0;
        free_multipath_regression_peers(client, server, saved_ctx);
    }

    quic_now = saved_now;
}

#endif
