# Import your friend's original dependencies
import socket
import struct

# Import your new standalone modular security engines
from IDS import IntrusionDetectionSystem
from IPS import IntrusionPreventionSystem
from sniffer import NetworkSnifferr
from parser import parsed_packet

# --- (Your friend's NetworkSnifferr and PacketParser classes remain identical here) ---
# class NetworkSnifferr: ...
# class PacketParser: ...

if __name__ == "__main__":
    TARGET_IP = '192.168.56.1'  # Update with your local adapter interface IP
    PORT = 0

    # Initialize the packet sniffer layer
    sniffer = NetworkSnifferr(TARGET_IP)
    sniffer.initialize_raw_socket(TARGET_IP, PORT)
    
    # Instantiate the separated security components
    ids = IntrusionDetectionSystem()
    ips = IntrusionPreventionSystem()

    print(f"\n=======================================================")
    print(f"    MODULAR SECURITY PLATFORM INITIALIZED ({TARGET_IP}) ")
    print(f"=======================================================")
    print("Engines deployed. Real-time interception loop active...\n")

    try:
        while True:
            # 1. Capture raw binary packets from the network adapter
            raw_packet, _ = sniffer.sock.recvfrom(65535)
            
            # 2. Run structural network decoding calculations
            parsed_packet = parsed_packet.parse_packet_layers(raw_packet)
            
            if parsed_packet:
                # 3. Stream parsed statistics to the standalone IDS file module
                threat_alert = ids.analyze_packet(parsed_packet)
                
                # 4. If the IDS flags an incident, send the alert payload to the IPS file module
                if threat_alert:
                    ips.take_action(threat_alert)
                    
    except KeyboardInterrupt:
        print("\n[+] System execution halted by operator command. Closing tracking channels safely.")