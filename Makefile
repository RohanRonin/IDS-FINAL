# Makefile for Network IDS

CXX = g++
CXXFLAGS = -std=c++11 -Wall -Wextra -O2 -fPIC
LIBS = -lpcap -lpthread -ljsoncpp
INCLUDES = -I.

# Source files
SOURCES = packet_capture.cpp signature_engine.cpp
OBJECTS = $(SOURCES:.cpp=.o)

# Targets
SHARED_LIB = libpacket_capture.so
MAIN_EXEC = packet_capture_main

# Default target
all: $(SHARED_LIB) $(MAIN_EXEC)

# Shared library
$(SHARED_LIB): $(OBJECTS)
	$(CXX) -shared -o $@ $^ $(LIBS)

# Main executable for testing
$(MAIN_EXEC): main.cpp $(OBJECTS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ $^ $(LIBS)

# Object files
%.o: %.cpp %.h
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c $< -o $@

# Main object (no header file)
main.o: main.cpp
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c $< -o $@

# Create main.cpp for standalone testing
main.cpp:
	@echo "Creating main.cpp..."
	@cat > main.cpp << 'EOF'
#include "packet_capture.h"
#include "signature_engine.h"
#include <iostream>
#include <signal.h>
#include <unistd.h>
#include <json/json.h>

static bool running = true;

void signal_handler(int signum) {
    running = false;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <interface> [--signatures <file>]" << std::endl;
        return 1;
    }
    
    std::string interface = argv[1];
    std::string sig_file = "config/attack_signatures.json";
    
    // Parse command line arguments
    for (int i = 2; i < argc; i++) {
        if (std::string(argv[i]) == "--signatures" && i + 1 < argc) {
            sig_file = argv[i + 1];
            i++;
        }
    }
    
    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize packet capture
    PacketCapture capture(interface);
    if (!capture.initialize()) {
        std::cerr << "Failed to initialize packet capture" << std::endl;
        return 1;
    }
    
    // Initialize signature engine
    SignatureEngine sig_engine;
    if (!sig_engine.load_signatures(sig_file)) {
        std::cerr << "Warning: Failed to load signatures" << std::endl;
    }
    
    // Set up callbacks
    capture.set_packet_callback([&sig_engine](const PacketInfo& packet) {
        // Output packet info as JSON
        Json::Value packet_json;
        packet_json["type"] = "packet";
        packet_json["packet_info"]["src_ip"] = packet.src_ip;
        packet_json["packet_info"]["dst_ip"] = packet.dst_ip;
        packet_json["packet_info"]["src_port"] = packet.src_port;
        packet_json["packet_info"]["dst_port"] = packet.dst_port;
        packet_json["packet_info"]["protocol"] = (int)packet.protocol;
        packet_json["packet_info"]["packet_size"] = packet.packet_size;
        packet_json["packet_info"]["timestamp"] = packet.timestamp;
        
        Json::StreamWriterBuilder builder;
        std::cout << Json::writeString(builder, packet_json) << std::endl;
        
        // Analyze with signature engine
        sig_engine.analyze_packet(packet);
    });
    
    sig_engine.set_alert_callback([](const Alert& alert) {
        // Output alert as JSON
        Json::Value alert_json;
        alert_json["type"] = "alert";
        alert_json["alert"]["signature_id"] = alert.signature_id;
        alert_json["alert"]["attack_name"] = alert.attack_name;
        alert_json["alert"]["src_ip"] = alert.src_ip;
        alert_json["alert"]["dst_ip"] = alert.dst_ip;
        alert_json["alert"]["src_port"] = alert.src_port;
        alert_json["alert"]["dst_port"] = alert.dst_port;
        alert_json["alert"]["protocol"] = alert.protocol;
        alert_json["alert"]["severity"] = alert.severity;
        alert_json["alert"]["timestamp"] = alert.timestamp;
        alert_json["alert"]["description"] = alert.description;
        
        Json::StreamWriterBuilder builder;
        std::cout << Json::writeString(builder, alert_json) << std::endl;
    });
    
    // Start capture
    if (!capture.start_capture()) {
        std::cerr << "Failed to start packet capture" << std::endl;
        return 1;
    }
    
    std::cout << "Packet capture started on " << interface << std::endl;
    
    // Main loop
    while (running && capture.is_running()) {
        sleep(1);
    }
    
    capture.stop_capture();
    std::cout << "Packet capture stopped" << std::endl;
    
    return 0;
}
EOF

# Clean up
clean:
	rm -f $(OBJECTS) $(SHARED_LIB) $(MAIN_EXEC) main.cpp main.o

# Install dependencies (Ubuntu/Debian)
install-deps:
	sudo apt-get update
	sudo apt-get install -y libpcap-dev libjsoncpp-dev build-essential python3-dev python3-pip
	pip3 install flask scapy numpy pandas psutil

# Create directories
setup:
	mkdir -p config logs static templates

# Full setup
full-setup: setup install-deps all

.PHONY: all clean install-deps setup full-setup