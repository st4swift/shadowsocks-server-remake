#ifndef SS2022_SRV_UDP_RELAY_H
#define SS2022_SRV_UDP_RELAY_H

#include "config/config.h"
#include "event/loop.h"

typedef struct ss_udp_server ss_udp_server_t;

ss_udp_server_t *ss_udp_server_start(ss_loop_t *loop, const ss_srv_config_t *cfg, char *err, size_t err_len);
void ss_udp_server_stop(ss_udp_server_t *srv);

uint64_t ss_udp_server_active_sessions(const ss_udp_server_t *srv);
uint64_t ss_udp_server_bytes_tx(const ss_udp_server_t *srv);
uint64_t ss_udp_server_bytes_rx(const ss_udp_server_t *srv);
uint64_t ss_udp_server_tx_drops(const ss_udp_server_t *srv);

#endif /* SS2022_SRV_UDP_RELAY_H */
