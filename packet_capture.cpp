#include "packet_capture.h"
#include <iostream>
#include <cstring>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <chrono>

PacketCapture::PacketCapture(const std::string& iface) 
    : handle(nullptr), interface(iface), running(false) {
}

PacketCapture::~PacketCapture() {
    stop_capture();
    if (handle) {
        pcap_close(handle);
    }
}

bool PacketCapture::initialize() {
    char errbuf[PCAP_ERRBUF_SIZE];
    
    // Open the network interface for packet capture
    handle = pcap_open_live(interface.c_str(), BUFSIZ, 1, 1000, errbuf);
    if (handle == nullptr) {
        std::cerr << "Error opening interface " << interface << ": " << errbuf << std::endl;
        return false;
    }
    
    // Check if the interface provides Ethernet headers
    if (pcap_datalink(handle) != DLT_EN10MB) {
        std::cerr << "Interface " << interface << " doesn't provide Ethernet headers" << std::endl;
        return false;
    }
    
    std::cout << "Packet capture initialized on interface: " << interface << std::endl;
    return true;
}

bool PacketCapture::set_filter(const std::string& filter_expr) {
    if (!handle) {
        std::cerr << "Packet capture not initialized" << std::endl;
        return false;
    }
    
    struct bpf_program fp;
    bpf_u_int32 mask;
    bpf_u_int32 net;
    char errbuf[PCAP_ERRBUF_SIZE];
    
    // Get network number and mask
    if (pcap_lookupnet(interface.c_str(), &net, &mask, errbuf) == -1) {
        std::cerr << "Warning: Can't get netmask for device " << interface << std::endl;
        net = 0;
        mask = 0;
    }
    
    // Compile the filter expression
    if (pcap_compile(handle, &fp, filter_expr.c_str(), 0, net) == -1) {
        std::cerr << "Error compiling filter: " << pcap_geterr(handle) << std::endl;
        return false;
    }
    
    // Apply the filter
    if (pcap_setfilter(handle, &fp) == -1) {
        std::cerr << "Error setting filter: " << pcap_geterr(handle) << std::endl;
        pcap_freecode(&fp);
        return false;
    }
    
    pcap_freecode(&fp);
    filter = filter_expr;
    std::cout << "Filter set: " << filter_expr << std::endl;
    return true;
}

void PacketCapture::set_packet_callback(std::function<void(const PacketInfo&)> callback) {
    packet_callback = callback;
}

bool PacketCapture::start_capture() {
    if (!handle) {
        std::cerr << "Packet capture not initialized" << std::endl;
        return false;
    }
    
    if (running) {
        std::cerr << "Packet capture already running" << std::endl;
        return false;
    }
    
    running = true;
    capture_thread = std::thread(&PacketCapture::capture_loop, this);
    std::cout << "Packet capture started" << std::endl;
    return true;
}

void PacketCapture::stop_capture() {
    if (running) {
        running = false;
        if (handle) {
            pcap_breakloop(handle);
        }
        if (capture_thread.joinable()) {
            capture_thread.join();
        }
        std::cout << "Packet capture stopped" << std::endl;
    }
}

bool PacketCapture::is_running() const {
    return running;
}

std::string PacketCapture::get_error() const {
    if (handle) {
        return std::string(pcap_geterr(handle));
    }
    return "Handle not initialized";
}

void PacketCapture::capture_loop() {
    if (!handle) return;
    
    // Start packet capture loop
    pcap_loop(handle, -1, packet_handler, reinterpret_cast<u_char*>(this));
}

void PacketCapture::packet_handler(u_char* user_data, const struct pcap_pkthdr* header, const u_char* packet) {
    PacketCapture* capture = reinterpret_cast<PacketCapture*>(user_data);
    if (capture && capture->running) {
        capture->parse_packet(header, packet);
    }
}

void PacketCapture::parse_packet(const struct pcap_pkthdr* header, const u_char* packet) {
    PacketInfo packet_info;
    
    // Get timestamp
    auto now = std::chrono::high_resolution_clock::now();
    auto duration = now.time_since_epoch();
    packet_info.timestamp = std::chrono::duration<double>(duration).count();
    
    packet_info.packet_size = header->len;
    packet_info.raw_data = packet;
    packet_info.raw_length = header->caplen;
    
    // Parse Ethernet header
    struct ethhdr* eth_header = (struct ethhdr*)packet;
    
    // Check if it's an IP packet
    if (ntohs(eth_header->h_proto) == ETH_P_IP) {
        // Parse IP header
        struct iphdr* ip_header = (struct iphdr*)(packet + sizeof(struct ethhdr));
        
        // Convert IP addresses to strings
        struct in_addr src_addr, dst_addr;
        src_addr.s_addr = ip_header->saddr;
        dst_addr.s_addr = ip_header->daddr;
        
        packet_info.src_ip = inet_ntoa(src_addr);
        packet_info.dst_ip = inet_ntoa(dst_addr);
        packet_info.protocol = ip_header->protocol;
        
        // Parse transport layer headers
        int ip_header_length = ip_header->ihl * 4;
        
        if (ip_header->protocol == IPPROTO_TCP) {
            struct tcphdr* tcp_header = (struct tcphdr*)(packet + sizeof(struct ethhdr) + ip_header_length);
            packet_info.src_port = ntohs(tcp_header->source);
            packet_info.dst_port = ntohs(tcp_header->dest);
        } else if (ip_header->protocol == IPPROTO_UDP) {
            struct udphdr* udp_header = (struct udphdr*)(packet + sizeof(struct ethhdr) + ip_header_length);
            packet_info.src_port = ntohs(udp_header->source);
            packet_info.dst_port = ntohs(udp_header->dest);
        } else {
            packet_info.src_port = 0;
            packet_info.dst_port = 0;
        }
        
        // Call the callback function if set
        if (packet_callback) {
            packet_callback(packet_info);
        }
    }
}
