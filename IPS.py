import logging
import subprocess

# Configure the local audit log loop to write file-based records permanently
logging.basicConfig(
    filename='security_alerts.log',
    level=logging.WARNING,
    format='%(asctime)s - [%(levelname)s] - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

class IntrusionPreventionSystem:
    def __init__(self):
        # Keep track of who we've already blocked to minimize CPU overhead
        self.blocked_ips = set()

    def take_action(self, alert_data: dict):
        """Processes defensive maneuvers on a confirmed IDS threat alert packet."""
        if not alert_data:
            return

        ip_to_block = alert_data["ip"]
        alert_msg = f"{alert_data['msg']} originating from source host IP: {ip_to_block}"

        # 1. Output alerts directly to the administration console and the persistent log file
        print(f"\n[!!!] ALERT TRIGGERED: {alert_msg}")
        logging.warning(alert_msg)

        # 2. Deploy mitigation tasks if the target is unblocked
        if ip_to_block not in self.blocked_ips:
            print(f"[***] IPS RULE DEFENSE: Dynamically configuring firewall to block traffic from {ip_to_block}...")
            self.execute_firewall_block(ip_to_block)
            self.blocked_ips.add(ip_to_block)

    def execute_firewall_block(self, ip: str):
        """Constructs and deploys an inline blocking boundary rule via system subprocess."""
        rule_name = f"AUTOMATED_IPS_BLOCK_{ip.replace('.', '_')}"
        
        # Native Windows command to strictly drop inbound communication profiles from an exact host IP
        cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip}'
        
        try:
            # Send the command out to the native shell interface
            subprocess.run(cmd, shell=True, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            print(f"[SUCCESS] OS Firewall rules refreshed. Malicious node {ip} is now dropped at the border.")
        except subprocess.CalledProcessError:
            print(f"[FAILURE] Command failed. Please verify that this code is executing inside an Admin shell context.")