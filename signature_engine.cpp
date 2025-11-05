#ifndef WHITELIST_MANAGER_H
#define WHITELIST_MANAGER_H

#include <string>
#include <vector>
#include <unordered_set>
#include <regex>
#include <fstream>
#include <json/json.h>

class WhitelistManager {
private:
    std::unordered_set<std::string> whitelisted_domains;
    std::unordered_set<std::string> whitelisted_ips;
    std::unordered_set<int> whitelisted_ports;
    std::vector<std::regex> whitelisted_patterns;
    
public:
    WhitelistManager() {}
    
    bool load_whitelist(const std::string& config_file) {
        std::ifstream file(config_file);
        if (!file.is_open()) {
            return false;
        }
        
        Json::Value root;
        Json::Reader reader;
        
        if (!reader.parse(file, root)) {
            return false;
        }
        
        // Load whitelisted domains
        if (root.isMember("detection") && 
            root["detection"].isMember("whitelist") && 
            root["detection"]["whitelist"].isMember("domains")) {
            
            for (const auto& domain : root["detection"]["whitelist"]["domains"]) {
                whitelisted_domains.insert(domain.asString());
            }
        }
        
        // Load whitelisted IPs
        if (root.isMember("detection") && 
            root["detection"].isMember("whitelist") && 
            root["detection"]["whitelist"].isMember("ip_ranges")) {
            
            for (const auto& ip : root["detection"]["whitelist"]["ip_ranges"]) {
                whitelisted_ips.insert(ip.asString());
            }
        }
        
        // Load whitelisted ports
        if (root.isMember("detection") && 
            root["detection"].isMember("whitelist") && 
            root["detection"]["whitelist"].isMember("ports")) {
            
            for (const auto& port : root["detection"]["whitelist"]["ports"]) {
                whitelisted_ports.insert(port.asInt());
            }
        }
        
        return true;
    }
    
    bool is_whitelisted_ip(const std::string& ip) {
        // Simple exact match for now - you could implement CIDR matching
        return whitelisted_ips.find(ip) != whitelisted_ips.end();
    }
    
    bool is_whitelisted_domain(const std::string& domain) {
        // Check exact match first
        if (whitelisted_domains.find(domain) != whitelisted_domains.end()) {
            return true;
        }
        
        // Check if any whitelisted domain is a suffix
        for (const auto& white_domain : whitelisted_domains) {
            if (domain.length() >= white_domain.length()) {
                size_t pos = domain.length() - white_domain.length();
                if (domain.substr(pos) == white_domain) {
                    return true;
                }
            }
        }
        
        return false;
    }
    
    bool is_whitelisted_port(int port) {
        return whitelisted_ports.find(port) != whitelisted_ports.end();
    }
    
    double calculate_whitelist_confidence(const std::string& src_ip, 
                                         const std::string& dst_ip, 
                                         int dst_port) {
        double confidence = 1.0;
        
        // Reduce confidence if source or destination is whitelisted
        if (is_whitelisted_ip(src_ip) || is_whitelisted_ip(dst_ip)) {
            confidence *= 0.3; // Significantly reduce confidence
        }
        
        if (is_whitelisted_port(dst_port)) {
            confidence *= 0.5; // Moderately reduce confidence
        }
        
        return confidence;
    }
};

// Enhanced signature matching with whitelist check
bool SignatureEngine::match_signature_with_whitelist(const AttackSignature& sig, 
                                                    const PacketInfo& packet) {
    // First check whitelist
    double whitelist_confidence = whitelist_manager.calculate_whitelist_confidence(
        packet.src_ip, packet.dst_ip, packet.dst_port
    );
    
    // If confidence is very low due to whitelisting, skip this signature
    if (whitelist_confidence < 0.1) {
        return false;
    }
    
    // Perform normal signature matching
    bool matches = match_signature(sig, packet);
    
    if (matches) {
        // Adjust alert confidence based on whitelist status
        // This would be used in alert generation
        return true;
    }
    
    return false;
}

#endif // WHITELIST_MANAGER_H