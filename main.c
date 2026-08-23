#define _GNU_SOURCE
#include "checksum.h"
#include "nat.h"
#include <stdlib.h>
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <unistd.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <errno.h>
#include <time.h>

#define UDP 17
#define ICMP 1
#define MAX_EVENTS 10

struct nat_table nat_table;

int main(void){
    nat_init(&nat_table);

    int sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    if(sockfd < 0){
        perror("socket problem");
        exit(EXIT_FAILURE);
    }

    system("iptables -t mangle -I PREROUTING -p udp --dport 12345:12350 -j MARK --set-mark 1 2>/dev/null");

    int flag = 1;
    if(setsockopt(sockfd, IPPROTO_IP, IP_HDRINCL, &flag, sizeof(flag)) < 0){
        perror("setsockopt problem");
        exit(EXIT_FAILURE);
    }

    int tun_fd = open("/dev/net/tun", O_RDWR);
    if(tun_fd < 0){
        perror("tun fd error");
        exit(EXIT_FAILURE);
    }

    struct ifreq interface_request;
    strcpy(interface_request.ifr_ifrn.ifrn_name, "tun0");
    interface_request.ifr_ifru.ifru_flags = IFF_TUN | IFF_NO_PI;

    if(ioctl(tun_fd, TUNSETIFF, &interface_request) < 0){
        perror("ioctl error");
        exit(EXIT_FAILURE);
    }

    system("ip addr add 192.168.100.1/24 dev tun0");
    system("ip addr add 192.168.100.2/24 dev tun0");
    system("ip link set tun0 up");
    system("ip route replace 192.168.100.0/24 dev tun0");
    system("ip route del local 192.168.100.1 dev tun0 2>/dev/null");

    int epoll_fd = epoll_create1(0);
    if(epoll_fd == -1){
        perror("epoll_create1 error");
        exit(EXIT_FAILURE);
    }

    struct epoll_event tun_event = {
        .events = EPOLLIN,
        .data.fd = tun_fd
    };

    if(epoll_ctl(epoll_fd, EPOLL_CTL_ADD, tun_fd, &tun_event) == -1){
        perror("epoll_ctl: tun error"); 
        exit(EXIT_FAILURE);
    }

    struct epoll_event sock_event = {
        .events = EPOLLIN,
        .data.fd = sockfd
    };

    if(epoll_ctl(epoll_fd, EPOLL_CTL_ADD, sockfd, &sock_event) == -1){
        perror("epoll_ctl: sock");
        exit(EXIT_FAILURE);
    }

    char buffer[2000];
    char read_buffer[2000] = {0};
    struct epoll_event events[MAX_EVENTS];

    printf("NAT сервер запущен\n");
    printf("Виртуальный IP: %s\n", VIRTUAL_IP);
    printf("Глобальный IP: %s\n", GLOBAL_IP);

    while(1){
        int num_events = epoll_wait(epoll_fd, events, MAX_EVENTS, -1);
        if(num_events == -1){
            if(errno == EINTR) continue;
            perror("epoll_wait error");
            break;
        }

        for (int i = 0; i < num_events; i++){
            if (events[i].data.fd == tun_fd){
                ssize_t n = read(tun_fd, buffer, sizeof(buffer));
                if (n < 0){
                    perror("read error");
                    continue;
                }

                struct iphdr *ip = (struct iphdr*)buffer;
                if (ip->version != 4) continue;

                printf("\n=== ПАКЕТ ИЗ TUN (%ld байт) ===\n", n);
                printf("Протокол: %d\n", ip->protocol);
                printf("От: %s\n", inet_ntoa(*(struct in_addr*)&ip->saddr));
                printf("К: %s\n", inet_ntoa(*(struct in_addr*)&ip->daddr));

                // ICMP (ping)
                if (ip->protocol == ICMP){
                    printf("\n🔵 ICMP ПАКЕТ ПОЛУЧЕН!\n");
                    printf("  От: %s\n", inet_ntoa(*(struct in_addr*)&ip->saddr));
                    printf("  К: %s\n", inet_ntoa(*(struct in_addr*)&ip->daddr));
                    
                    // Сохраняем IP отправителя
                    uint32_t sender_ip = ip->saddr;
                    uint32_t dest_ip = ip->daddr;
                    
                    // Меняем местами
                    ip->saddr = dest_ip;
                    ip->daddr = sender_ip;
                    
                    // Меняем тип ICMP с echo request (8) на echo reply (0)
                    unsigned char *icmp = (unsigned char*)(buffer + sizeof(struct iphdr));
                    icmp[0] = 0;  // type = echo reply
                    
                    // Пересчет ICMP checksum
                    uint16_t *icmp_checksum_ptr = (uint16_t*)(icmp + 2);
                    *icmp_checksum_ptr = 0;
                    *icmp_checksum_ptr = icmp_checksum(icmp, n - sizeof(struct iphdr));
                    
                    // Пересчет IP checksum
                    ip->check = 0;
                    ip->tot_len = htons(n);
                    ip->check = ip_checksum((unsigned short*)ip, sizeof(struct iphdr));
                    
                    // Отправляем обратно
                    ssize_t written = write(tun_fd, buffer, n);
                    if (written < 0){
                        perror("write ICMP error");
                    } else {
                        printf("✅ ICMP ответ отправлен (%ld байт)\n", written);
                    }
                    continue;
                }

                // UDP
                if (ip->protocol != UDP) continue;

                struct udphdr *udp = (struct udphdr*)(buffer + sizeof(struct iphdr));
                printf("UDP: %s:%d -> %s:%d\n", inet_ntoa(*(struct in_addr*)&ip->saddr), ntohs(udp->source), inet_ntoa(*(struct in_addr*)&ip->daddr), ntohs(udp->dest));

                if (ip->saddr == inet_addr(GLOBAL_IP)) continue;

                uint32_t real_dest_ip = ip->daddr;
                uint16_t real_dest_port = udp->dest;

                // DNS запрос к нашему виртуальному IP
                if (ip->daddr == inet_addr(VIRTUAL_IP) && udp->dest == htons(53)){
                    real_dest_ip = inet_addr(DNS_SERVER);
                    real_dest_port = htons(53);
                    printf("DNS запрос -> 8.8.8.8:53\n");
                }

                struct nat_entry *entry = nat_find_by_virtual(&nat_table, ip->saddr, udp->source);

                if (!entry){
                    entry = nat_create_entry(&nat_table, ip->saddr, udp->source, real_dest_ip, real_dest_port);
                    if (!entry){
                        printf("Error: таблица NAT заполнена\n");
                        continue;
                    }
                }

                ip->saddr = entry->global_ip;
                udp->source = entry->global_port;
                ip->daddr = entry->real_dest_ip;
                udp->dest = entry->real_dest_port;

                printf("NAT: %s:%d -> %s:%d\n", inet_ntoa(*(struct in_addr*)&ip->saddr), ntohs(udp->source), inet_ntoa(*(struct in_addr*)&ip->daddr), ntohs(udp->dest));

                ip->check = 0;
                ip->tot_len = htons(n);
                ip->check = ip_checksum((unsigned short*)ip, sizeof(struct iphdr));
                udp->check = 0;
                udp->check = udp_checksum(ip, udp, n - sizeof(struct iphdr));

                struct sockaddr_in destination = {
                    .sin_family = AF_INET,
                    .sin_port = entry->real_dest_port,
                    .sin_addr.s_addr = entry->real_dest_ip
                };

                if (sendto(sockfd, buffer, n, 0, (struct sockaddr*)&destination, sizeof(destination)) < 0){
                    perror("sendto error");
                } else {
                    printf("✓ Пакет отправлен на %s:%d\n", inet_ntoa(destination.sin_addr), ntohs(destination.sin_port));
                }
                entry->last_used = time(NULL);
            }

            else if (events[i].data.fd == sockfd){
                ssize_t recv_buf_size = recv(sockfd, read_buffer, sizeof(read_buffer), 0);
                if (recv_buf_size < 0){
                    perror("recv problem");
                    continue;
                }

                struct iphdr *ip_recv = (struct iphdr*)read_buffer;
                if (ip_recv->version != 4 || ip_recv->protocol != UDP) continue;

                struct udphdr *udp_recv = (struct udphdr*)(read_buffer + sizeof(struct iphdr));

                if (ntohs(udp_recv->dest) < 12345 || ntohs(udp_recv->dest) > 12350){
                    printf("⏭️ Пропускаем чужой пакет (порт %d)\n", ntohs(udp_recv->dest));
                    continue;
                }
                printf("\n=== ПАКЕТ ИЗ ИНТЕРНЕТА ===\n");
                printf("От: %s:%d\n", inet_ntoa(*(struct in_addr*)&ip_recv->saddr), ntohs(udp_recv->source));
                printf("К: %s:%d\n", inet_ntoa(*(struct in_addr*)&ip_recv->daddr), ntohs(udp_recv->dest));

                struct nat_entry *entry = nat_find_by_global(&nat_table, ip_recv->daddr, udp_recv->dest);

                if (entry){
                    printf("Найдена запись NAT: virtual=%s:%d\n", inet_ntoa(*(struct in_addr*)&entry->virtual_ip), ntohs(entry->virtual_port));

                    // Сохраняем данные клиента
                    uint32_t client_ip = entry->virtual_ip;
                    uint16_t client_port = entry->virtual_port;

                    // Модифицируем для отправки в TUN
                    ip_recv->daddr = client_ip;
                    udp_recv->dest = client_port;
                    udp_recv->source = htons(53);
                    ip_recv->saddr = inet_addr(VIRTUAL_IP);

                    printf("После NAT: %s:%d -> %s:%d\n", inet_ntoa(*(struct in_addr*)&ip_recv->saddr), ntohs(udp_recv->source), 
                        inet_ntoa(*(struct in_addr*)&ip_recv->daddr),
                        ntohs(udp_recv->dest));

                    // Пересчитываем контрольные суммы
                    ip_recv->check = 0;
                    ip_recv->tot_len = htons(recv_buf_size);
                    ip_recv->check = ip_checksum((unsigned short*)ip_recv, sizeof(struct iphdr));
                    udp_recv->check = 0;
                    udp_recv->check = udp_checksum(ip_recv, udp_recv, recv_buf_size - sizeof(struct iphdr));

                    ssize_t written = write(tun_fd, read_buffer, recv_buf_size);
                    if (written < 0){
                        perror("write to TUN error");
                    } else {
                        printf("✓ DNS ответ отправлен в TUN (%ld байт)\n", written);
                    }
                }
            }
        }
    }

    close(sockfd);
    close(tun_fd);
    close(epoll_fd);
    return 0;
}