#include "checksum.h"
#include <arpa/inet.h>

// IP checksum
uint16_t ip_checksum(unsigned short *buffer, int size) {
    unsigned long sum = 0;
    while (size > 1) {
        sum += *buffer++;
        size -= 2;
    }
    if (size) sum += *(unsigned char*)buffer;
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (uint16_t)(~sum);
}

// UDP checksum
uint16_t udp_checksum(struct iphdr *ip, struct udphdr *udp, int udp_len) {
    unsigned long sum = 0;
    unsigned short *ptr;
    int i;
    
    // Псевдозаголовок
    sum += (ip->saddr >> 16) & 0xffff;
    sum += ip->saddr & 0xffff;
    sum += (ip->daddr >> 16) & 0xffff;
    sum += ip->daddr & 0xffff;
    sum += htons(IPPROTO_UDP);
    sum += htons(udp_len);
    
    // UDP-заголовок + данные
    ptr = (unsigned short*)udp;
    for (i = 0; i < udp_len / 2; i++) {
        sum += *ptr++;
    }
    if (udp_len & 1) {
        sum += *(unsigned char*)ptr;
    }
    
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    
    return (uint16_t)(~sum);
}

// ICMP checksum
uint16_t icmp_checksum(unsigned char *icmp_data, int icmp_len) {
    unsigned long sum = 0;
    uint16_t *ptr = (uint16_t*)icmp_data;
    
    // Суммируем по 2 байта
    for (int i = 0; i < icmp_len / 2; i++) {
        sum += *ptr++;
    }
    
    // Если остался 1 байт
    if (icmp_len & 1) {
        sum += *(unsigned char*)ptr;
    }
    
    // Приводим к 16 битам
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    
    return (uint16_t)(~sum);
}