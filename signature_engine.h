#ifndef SIGNATURE_ENGINE_H
#define SIGNATURE_ENGINE_H

#include "packet_capture.h"
#include <string>
#include <vector>
#include <map>
#include <regex>
#include <functional>

struct AttackSignature {
    std::string id;
    std::string name;
    std::string description;
    std::string protocol;
    std::vector<uint16_t> ports;
    std::regex pattern;
    std::string severity;
    bool enabled;
};

struct Alert {
    std::string signature_id;
    std::string attack_name;
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    std::string protocol;
    std::string severity;
    double timestamp;
    std::string description;
};

class SignatureEngine {
private:
    std::vector<AttackSignature> signatures;
    std::function<void(const Alert&)> alert_callback;
    
    bool match_signature(const AttackSignature& sig, const PacketInfo& packet);
    std::string protocol_to_string(uint8_t protocol);

public:
    SignatureEngine();
    ~SignatureEngine();
    
    bool load_signatures(const std::string& signature_file);
    void set_alert_callback(std::function<void(const Alert&)> callback);
    void analyze_packet(const PacketInfo& packet);
    size_t get_signature_count() const;
    std::vector<std::string> get_signature_list() const;
};

#endif // SIGNATURE_ENGINE_H
