#ifndef PACKET_CAPTURE_H
#define PACKET_CAPTURE_H

#include <pcap.h>
#include <string>
#include <functional>
#include <thread>
#include <atomic>

struct PacketInfo {
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
    uint32_t packet_size;
    double timestamp;
    const u_char* raw_data;
    uint32_t raw_length;
};

class PacketCapture {
private:
    pcap_t* handle;
    std::string interface;
    std::string filter;
    std::thread capture_thread;
    std::atomic<bool> running;
    std::function<void(const PacketInfo&)> packet_callback;
    
    static void packet_handler(u_char* user_data, const struct pcap_pkthdr* header, const u_char* packet);
    void parse_packet(const struct pcap_pkthdr* header, const u_char* packet);
    void capture_loop();

public:
    PacketCapture(const std::string& iface);
    ~PacketCapture();
    
    bool initialize();
    bool set_filter(const std::string& filter_expr);
    void set_packet_callback(std::function<void(const PacketInfo&)> callback);
    bool start_capture();
    void stop_capture();
    bool is_running() const;
    std::string get_error() const;
};

#endif // PACKET_CAPTURE_H
