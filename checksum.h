#ifndef CHECKSUM_H
#define CHECKSUM_H

#include <stdint.h>
#include <linux/ip.h>
#include <linux/udp.h>

uint16_t ip_checksum(unsigned short *buffer, int size);
uint16_t udp_checksum(struct iphdr *ip, struct udphdr *udp, int udp_len);
uint16_t icmp_checksum(unsigned char *icmp_data, int icmp_len);

#endif