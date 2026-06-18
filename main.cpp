// Simple DHCP test client for Windows.
// Build with MSVC:
//   cl /EHsc /O2 /W4 main.cpp ws2_32.lib iphlpapi.lib /Fe:dhcptest.exe

#ifndef _WIN32
#error This tool is Windows-only. Build it with MSVC cl on Windows.
#endif

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")

constexpr uint8_t BOOTREQUEST = 1;
constexpr uint8_t HTYPE_ETHER = 1;
constexpr uint8_t HLEN_ETHER = 6;
constexpr uint16_t DHCP_CLIENT_PORT = 68;
constexpr uint16_t DHCP_SERVER_PORT = 67;
constexpr uint32_t MAGIC_COOKIE = 0x63825363;

enum DhcpMsgType : uint8_t {
    DHCPDISCOVER = 1,
    DHCPOFFER = 2,
    DHCPREQUEST = 3,
    DHCPDECLINE = 4,
    DHCPACK = 5,
    DHCPNAK = 6,
    DHCPRELEASE = 7,
    DHCPINFORM = 8
};

#pragma pack(push, 1)
struct BootpHeader {
    uint8_t op;
    uint8_t htype;
    uint8_t hlen;
    uint8_t hops;
    uint32_t xid;
    uint16_t secs;
    uint16_t flags;
    uint32_t ciaddr;
    uint32_t yiaddr;
    uint32_t siaddr;
    uint32_t giaddr;
    uint8_t chaddr[16];
    char sname[64];
    char file[128];
    uint32_t cookie;
};
#pragma pack(pop)

static std::string wsa_error() {
    return std::to_string(WSAGetLastError());
}

static std::string wide_to_utf8(const wchar_t *value) {
    if (!value) return {};

    const int required = WideCharToMultiByte(CP_UTF8, 0, value, -1, nullptr, 0, nullptr, nullptr);
    if (required <= 1) return {};

    std::string result(static_cast<size_t>(required), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value, -1, &result[0], required, nullptr, nullptr);
    if (!result.empty() && result.back() == '\0') {
        result.pop_back();
    }
    return result;
}

static std::string ip_to_str(uint32_t ip) {
    in_addr addr{};
    addr.s_addr = ip;

    char text[INET_ADDRSTRLEN]{};
    if (!InetNtopA(AF_INET, &addr, text, static_cast<DWORD>(sizeof(text)))) {
        return "(invalid)";
    }
    return text;
}

static bool parse_ipv4(const std::string &text, uint32_t &ip) {
    in_addr addr{};
    if (InetPtonA(AF_INET, text.c_str(), &addr) != 1) {
        return false;
    }

    ip = addr.s_addr;
    return true;
}

static std::string mac_to_str(const uint8_t *mac) {
    std::ostringstream ss;
    for (int i = 0; i < 6; ++i) {
        if (i) ss << ':';
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(mac[i]);
    }
    ss << std::dec;
    return ss.str();
}

struct NetworkInterface {
    std::string name;
    std::string description;
    std::string adapter_name;
    uint8_t mac[6]{};
    ULONG if_index = 0;
    bool is_up = false;
    std::vector<uint32_t> ipv4_addresses;
};

static std::string oper_status_name(bool is_up) {
    return is_up ? "up" : "down";
}

static std::vector<NetworkInterface> enumerate_interfaces() {
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG buflen = 0;

    DWORD res = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &buflen);
    if (res != ERROR_BUFFER_OVERFLOW || buflen == 0) {
        return {};
    }

    std::vector<uint8_t> buffer(buflen);
    auto *addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
    res = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, addrs, &buflen);
    if (res != NO_ERROR) {
        return {};
    }

    std::vector<NetworkInterface> interfaces;
    for (PIP_ADAPTER_ADDRESSES adapter = addrs; adapter; adapter = adapter->Next) {
        if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (adapter->PhysicalAddressLength < HLEN_ETHER) continue;

        NetworkInterface item{};
        std::memcpy(item.mac, adapter->PhysicalAddress, HLEN_ETHER);
        item.if_index = adapter->IfIndex;
        item.is_up = adapter->OperStatus == IfOperStatusUp;
        item.name = wide_to_utf8(adapter->FriendlyName);
        item.description = wide_to_utf8(adapter->Description);
        if (adapter->AdapterName) {
            item.adapter_name = adapter->AdapterName;
        }
        if (item.name.empty()) {
            item.name = item.adapter_name;
        }

        for (PIP_ADAPTER_UNICAST_ADDRESS address = adapter->FirstUnicastAddress; address; address = address->Next) {
            if (!address->Address.lpSockaddr || address->Address.lpSockaddr->sa_family != AF_INET) {
                continue;
            }

            auto *ipv4 = reinterpret_cast<sockaddr_in *>(address->Address.lpSockaddr);
            item.ipv4_addresses.push_back(ipv4->sin_addr.s_addr);
        }

        interfaces.push_back(item);
    }

    return interfaces;
}

static void print_interfaces(const std::vector<NetworkInterface> &interfaces, size_t selected_index) {
    std::cout << "\nNetwork interfaces:\n";
    if (interfaces.empty()) {
        std::cout << "  No active non-loopback interfaces with a MAC address were found.\n";
        return;
    }

    for (size_t i = 0; i < interfaces.size(); ++i) {
        const auto &iface = interfaces[i];
        std::cout << "  " << (i + 1) << ") ";
        if (i == selected_index) {
            std::cout << "* ";
        } else {
            std::cout << "  ";
        }
        std::cout << iface.name << " [" << oper_status_name(iface.is_up) << "]"
                  << " ifIndex=" << iface.if_index
                  << " MAC=" << mac_to_str(iface.mac);

        if (!iface.ipv4_addresses.empty()) {
            std::cout << " IPv4=";
            for (size_t j = 0; j < iface.ipv4_addresses.size(); ++j) {
                if (j) std::cout << ", ";
                std::cout << ip_to_str(iface.ipv4_addresses[j]);
            }
        } else {
            std::cout << " IPv4=(none)";
        }

        if (!iface.description.empty() && iface.description != iface.name) {
            std::cout << " - " << iface.description;
        }
        std::cout << '\n';
    }
}

static size_t default_interface_index(const std::vector<NetworkInterface> &interfaces) {
    for (size_t i = 0; i < interfaces.size(); ++i) {
        if (interfaces[i].is_up) {
            return i;
        }
    }
    return 0;
}

static bool choose_interface(const std::vector<NetworkInterface> &interfaces, size_t &selected_index, bool show_list) {
    if (interfaces.empty()) {
        return false;
    }

    if (show_list) {
        print_interfaces(interfaces, selected_index);
    }
    std::cout << "Select interface [1-" << interfaces.size() << "] or press Enter to keep "
              << (selected_index + 1) << ": ";

    std::string line;
    std::getline(std::cin, line);
    if (line.empty()) {
        return true;
    }

    std::istringstream input(line);
    size_t choice = 0;
    if (!(input >> choice) || choice == 0 || choice > interfaces.size()) {
        std::cout << "Invalid interface selection.\n";
        return false;
    }

    selected_index = choice - 1;
    return true;
}

static void append_opt(std::vector<uint8_t> &opts, uint8_t type, const void *data, size_t len) {
    opts.push_back(type);
    opts.push_back(static_cast<uint8_t>(len));

    const auto *bytes = static_cast<const uint8_t *>(data);
    opts.insert(opts.end(), bytes, bytes + len);
}

static std::map<uint8_t, std::vector<uint8_t>> parse_options(const uint8_t *opts, size_t len) {
    std::map<uint8_t, std::vector<uint8_t>> out;
    size_t i = 0;

    while (i < len) {
        uint8_t opt = opts[i++];
        if (opt == 0) continue;
        if (opt == 255) break;
        if (i >= len) break;

        uint8_t opt_len = opts[i++];
        if (i + opt_len > len) break;

        out[opt] = std::vector<uint8_t>(opts + i, opts + i + opt_len);
        i += opt_len;
    }

    return out;
}

static std::string read_option_string(const std::vector<uint8_t> &value) {
    return std::string(value.begin(), value.end());
}

static std::string read_option_hex(const std::vector<uint8_t> &value) {
    std::ostringstream ss;
    for (uint8_t byte : value) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte) << ' ';
    }
    return ss.str();
}

static std::string read_option_ascii(const std::vector<uint8_t> &value) {
    std::string text;
    text.reserve(value.size());
    for (uint8_t byte : value) {
        text.push_back(std::isprint(byte) ? static_cast<char>(byte) : '.');
    }
    return text;
}

static std::string read_option_iplist(const std::vector<uint8_t> &value) {
    std::ostringstream ss;
    for (size_t i = 0; i + 3 < value.size(); i += 4) {
        uint32_t ip = 0;
        std::memcpy(&ip, &value[i], sizeof(ip));
        if (i) ss << ", ";
        ss << ip_to_str(ip);
    }
    return ss.str();
}

static uint8_t read_u8(const std::vector<uint8_t> &value) {
    return value.empty() ? 0 : value[0];
}

static uint16_t read_u16(const std::vector<uint8_t> &value) {
    uint16_t number = 0;
    if (value.size() >= sizeof(number)) {
        std::memcpy(&number, value.data(), sizeof(number));
    }
    return ntohs(number);
}

static uint32_t read_u32(const std::vector<uint8_t> &value) {
    uint32_t number = 0;
    if (value.size() >= sizeof(number)) {
        std::memcpy(&number, value.data(), sizeof(number));
    }
    return ntohl(number);
}

static int32_t read_i32(const std::vector<uint8_t> &value) {
    return static_cast<int32_t>(read_u32(value));
}

static std::string format_seconds(uint32_t seconds) {
    std::ostringstream ss;
    ss << seconds << "s";
    if (seconds >= 3600 && seconds % 3600 == 0) {
        ss << " (" << (seconds / 3600) << "h)";
    } else if (seconds >= 60 && seconds % 60 == 0) {
        ss << " (" << (seconds / 60) << "m)";
    }
    return ss.str();
}

static std::string format_unix_time(uint32_t seconds) {
    std::ostringstream ss;
    ss << seconds << " (Unix time)";
    return ss.str();
}

static const char *dhcp_message_type_name(uint8_t type) {
    switch (type) {
        case DHCPDISCOVER: return "DHCPDISCOVER";
        case DHCPOFFER: return "DHCPOFFER";
        case DHCPREQUEST: return "DHCPREQUEST";
        case DHCPDECLINE: return "DHCPDECLINE";
        case DHCPACK: return "DHCPACK";
        case DHCPNAK: return "DHCPNAK";
        case DHCPRELEASE: return "DHCPRELEASE";
        case DHCPINFORM: return "DHCPINFORM";
        case 9: return "DHCPFORCERENEW";
        case 10: return "DHCPLEASEQUERY";
        case 11: return "DHCPLEASEUNASSIGNED";
        case 12: return "DHCPLEASEUNKNOWN";
        case 13: return "DHCPLEASEACTIVE";
        case 14: return "DHCPBULKLEASEQUERY";
        case 15: return "DHCPLEASEQUERYDONE";
        case 16: return "DHCPACTIVELEASEQUERY";
        case 17: return "DHCPLEASEQUERYSTATUS";
        case 18: return "DHCPTLS";
        default: return "Unknown";
    }
}

static const char *option_name(uint8_t code) {
    switch (code) {
        case 0: return "Pad";
        case 1: return "Subnet Mask";
        case 2: return "Time Offset";
        case 3: return "Router";
        case 4: return "Time Server";
        case 5: return "Name Server";
        case 6: return "Domain Server";
        case 7: return "Log Server";
        case 8: return "Quotes Server";
        case 9: return "LPR Server";
        case 10: return "Impress Server";
        case 11: return "RLP Server";
        case 12: return "Hostname";
        case 13: return "Boot File Size";
        case 14: return "Merit Dump File";
        case 15: return "Domain Name";
        case 16: return "Swap Server";
        case 17: return "Root Path";
        case 18: return "Extension File";
        case 19: return "Forward On/Off";
        case 20: return "SrcRte On/Off";
        case 21: return "Policy Filter";
        case 22: return "Max DG Assembly";
        case 23: return "Default IP TTL";
        case 24: return "MTU Timeout";
        case 25: return "MTU Plateau";
        case 26: return "MTU Interface";
        case 27: return "MTU Subnet";
        case 28: return "Broadcast Address";
        case 29: return "Mask Discovery";
        case 30: return "Mask Supplier";
        case 31: return "Router Discovery";
        case 32: return "Router Request";
        case 33: return "Static Route";
        case 34: return "Trailers";
        case 35: return "ARP Timeout";
        case 36: return "Ethernet";
        case 37: return "TCP Default TTL";
        case 38: return "Keepalive Time";
        case 39: return "Keepalive Data";
        case 40: return "NIS Domain";
        case 41: return "NIS Servers";
        case 42: return "NTP Servers";
        case 43: return "Vendor Specific";
        case 44: return "NETBIOS Name Srv";
        case 45: return "NETBIOS Dist Srv";
        case 46: return "NETBIOS Node Type";
        case 47: return "NETBIOS Scope";
        case 48: return "X Window Font";
        case 49: return "X Window Manager";
        case 50: return "Address Request";
        case 51: return "Address Time";
        case 52: return "Overload";
        case 53: return "DHCP Msg Type";
        case 54: return "DHCP Server Id";
        case 55: return "Parameter List";
        case 56: return "DHCP Message";
        case 57: return "DHCP Max Msg Size";
        case 58: return "Renewal Time";
        case 59: return "Rebinding Time";
        case 60: return "Class Id";
        case 61: return "Client Id";
        case 62: return "NetWare/IP Domain";
        case 63: return "NetWare/IP Option";
        case 64: return "NIS-Domain-Name";
        case 65: return "NIS-Server-Addr";
        case 66: return "Server-Name";
        case 67: return "Bootfile-Name";
        case 68: return "Home-Agent-Addrs";
        case 69: return "SMTP-Server";
        case 70: return "POP3-Server";
        case 71: return "NNTP-Server";
        case 72: return "WWW-Server";
        case 73: return "Finger-Server";
        case 74: return "IRC-Server";
        case 75: return "StreetTalk-Server";
        case 76: return "STDA-Server";
        case 77: return "User-Class";
        case 78: return "Directory Agent";
        case 79: return "Service Scope";
        case 80: return "Rapid Commit";
        case 81: return "Client FQDN";
        case 82: return "Relay Agent Information";
        case 83: return "iSNS";
        case 84: return "REMOVED/Unassigned";
        case 85: return "NDS Servers";
        case 86: return "NDS Tree Name";
        case 87: return "NDS Context";
        case 88: return "BCMCS Controller Domain Name list";
        case 89: return "BCMCS Controller IPv4 address option";
        case 90: return "Authentication";
        case 91: return "client-last-transaction-time";
        case 92: return "associated-ip";
        case 93: return "Client System";
        case 94: return "Client NDI";
        case 95: return "LDAP";
        case 96: return "REMOVED/Unassigned";
        case 97: return "UUID/GUID";
        case 98: return "User-Auth";
        case 99: return "GEOCONF_CIVIC";
        case 100: return "PCode";
        case 101: return "TCode";
        case 108: return "IPv6-Only Preferred";
        case 109: return "OPTION_DHCP4O6_S46_SADDR";
        case 110: return "REMOVED/Unassigned";
        case 111: return "Unassigned";
        case 112: return "Netinfo Address";
        case 113: return "Netinfo Tag";
        case 114: return "DHCP Captive-Portal";
        case 115: return "REMOVED/Unassigned";
        case 116: return "Auto-Config";
        case 117: return "Name Service Search";
        case 118: return "Subnet Selection Option";
        case 119: return "Domain Search";
        case 120: return "SIP Servers DHCP Option";
        case 121: return "Classless Static Route Option";
        case 122: return "CCC";
        case 123: return "GeoConf Option";
        case 124: return "V-I Vendor Class";
        case 125: return "V-I Vendor-Specific Information";
        case 126: return "Removed/Unassigned";
        case 127: return "Removed/Unassigned";
        case 128: return "PXE/Etherboot/DOCSIS/TFTP Server (vendor specific)";
        case 129: return "PXE/Etherboot/Call Server (vendor specific)";
        case 130: return "PXE/Etherboot/Discrimination String (vendor specific)";
        case 131: return "PXE/Remote Statistics Server (vendor specific)";
        case 132: return "PXE/IEEE 802.1Q VLAN ID (vendor specific)";
        case 133: return "PXE/IEEE 802.1D Priority (vendor specific)";
        case 134: return "PXE/Diffserv Code Point (vendor specific)";
        case 135: return "PXE/HTTP Proxy (vendor specific)";
        case 136: return "OPTION_PANA_AGENT";
        case 137: return "OPTION_V4_LOST";
        case 138: return "OPTION_CAPWAP_AC_V4";
        case 139: return "OPTION-IPv4_Address-MoS";
        case 140: return "OPTION-IPv4_FQDN-MoS";
        case 141: return "SIP UA Configuration Service Domains";
        case 142: return "OPTION-IPv4_Address-ANDSF";
        case 143: return "OPTION_V4_SZTP_REDIRECT";
        case 144: return "GeoLoc";
        case 145: return "FORCERENEW_NONCE_CAPABLE";
        case 146: return "RDNSS Selection";
        case 147: return "OPTION_V4_DOTS_RI";
        case 148: return "OPTION_V4_DOTS_ADDRESS";
        case 149: return "Unassigned";
        case 150: return "TFTP server address / Etherboot / GRUB config path";
        case 151: return "status-code";
        case 152: return "base-time";
        case 153: return "start-time-of-state";
        case 154: return "query-start-time";
        case 155: return "query-end-time";
        case 156: return "dhcp-state";
        case 157: return "data-source";
        case 158: return "OPTION_V4_PCP_SERVER";
        case 159: return "OPTION_V4_PORTPARAMS";
        case 160: return "Unassigned";
        case 161: return "OPTION_MUD_URL_V4";
        case 162: return "OPTION_V4_DNR";
        case 175: return "Etherboot";
        case 176: return "IP Telephone";
        case 177: return "Etherboot / PacketCable and CableHome";
        case 208: return "PXELINUX Magic";
        case 209: return "Configuration File";
        case 210: return "Path Prefix";
        case 211: return "Reboot Time";
        case 212: return "OPTION_6RD";
        case 213: return "OPTION_V4_ACCESS_DOMAIN";
        case 220: return "Subnet Allocation Option";
        case 221: return "Virtual Subnet Selection (VSS) Option";
        case 252: return "Proxy Auto-Discovery";
        case 255: return "End";
        default:
            if (code >= 102 && code <= 107) return "REMOVED/Unassigned";
            if (code >= 163 && code <= 174) return "Unassigned";
            if (code >= 178 && code <= 207) return "Unassigned";
            if (code >= 214 && code <= 219) return "Unassigned";
            if (code >= 222 && code <= 223) return "Unassigned";
            if (code >= 224 && code <= 254) return "Reserved (Private Use)";
            return "Unknown";
    }
}

static bool is_ip_list_option(uint8_t code) {
    switch (code) {
        case 1:
        case 3:
        case 4:
        case 5:
        case 6:
        case 7:
        case 8:
        case 9:
        case 10:
        case 11:
        case 16:
        case 28:
        case 32:
        case 41:
        case 42:
        case 44:
        case 45:
        case 48:
        case 49:
        case 50:
        case 54:
        case 65:
        case 68:
        case 69:
        case 70:
        case 71:
        case 72:
        case 73:
        case 74:
        case 75:
        case 76:
        case 89:
        case 92:
        case 118:
        case 138:
        case 142:
        case 148:
            return true;
        default:
            return false;
    }
}

static bool is_string_option(uint8_t code) {
    switch (code) {
        case 12:
        case 14:
        case 15:
        case 17:
        case 18:
        case 40:
        case 47:
        case 56:
        case 60:
        case 62:
        case 64:
        case 66:
        case 67:
        case 86:
        case 87:
        case 100:
        case 101:
        case 113:
        case 114:
        case 161:
        case 209:
        case 210:
        case 213:
        case 252:
            return true;
        default:
            return false;
    }
}

static std::string format_parameter_request_list(const std::vector<uint8_t> &value) {
    std::ostringstream ss;
    for (size_t i = 0; i < value.size(); ++i) {
        if (i) ss << ", ";
        ss << static_cast<int>(value[i]) << " (" << option_name(value[i]) << ")";
    }
    return ss.str();
}

static std::string format_client_identifier(const std::vector<uint8_t> &value) {
    if (value.empty()) return "";

    std::ostringstream ss;
    ss << "hardware type " << static_cast<int>(value[0]);
    if (value[0] == HTYPE_ETHER && value.size() >= 7) {
        ss << ", MAC " << mac_to_str(value.data() + 1);
    } else if (value.size() > 1) {
        std::vector<uint8_t> id(value.begin() + 1, value.end());
        ss << ", id hex=" << read_option_hex(id);
    }
    return ss.str();
}

static std::string format_option_value(uint8_t code, const std::vector<uint8_t> &value) {
    if (is_ip_list_option(code)) {
        return read_option_iplist(value);
    }
    if (is_string_option(code)) {
        return read_option_string(value);
    }

    std::ostringstream ss;
    switch (code) {
        case 2:
            ss << read_i32(value) << "s";
            return ss.str();
        case 13:
            ss << read_u16(value) << " blocks (" << (read_u16(value) * 512U) << " bytes)";
            return ss.str();
        case 25:
        case 93:
        case 117:
            for (size_t i = 0; i + 1 < value.size(); i += 2) {
                if (i) ss << ", ";
                uint16_t item = 0;
                std::memcpy(&item, &value[i], sizeof(item));
                ss << ntohs(item);
            }
            return ss.str();
        case 24:
        case 35:
        case 38:
        case 51:
        case 58:
        case 59:
        case 91:
        case 108:
        case 153:
        case 211:
            return format_seconds(read_u32(value));
        case 152:
        case 154:
        case 155:
            return format_unix_time(read_u32(value));
        case 19:
        case 20:
        case 27:
        case 29:
        case 30:
        case 31:
        case 34:
        case 36:
        case 39:
        case 116:
        case 145:
            return read_u8(value) ? "enabled" : "disabled";
        case 22:
        case 26:
        case 57:
        case 159:
            ss << read_u16(value);
            return ss.str();
        case 23:
        case 37:
        case 46:
        case 52:
        case 156:
        case 157:
            ss << static_cast<int>(read_u8(value));
            return ss.str();
        case 53: {
            uint8_t type = read_u8(value);
            ss << dhcp_message_type_name(type) << " (" << static_cast<int>(type) << ")";
            return ss.str();
        }
        case 55:
            return format_parameter_request_list(value);
        case 61:
            return format_client_identifier(value);
        case 21:
        case 33:
        case 43:
        case 63:
        case 77:
        case 78:
        case 79:
        case 81:
        case 82:
        case 83:
        case 88:
        case 90:
        case 94:
        case 97:
        case 98:
        case 99:
        case 109:
        case 120:
        case 121:
        case 122:
        case 123:
        case 124:
        case 125:
        case 136:
        case 137:
        case 139:
        case 140:
        case 141:
        case 143:
        case 144:
        case 146:
        case 147:
        case 150:
        case 151:
        case 158:
        case 162:
        case 175:
        case 176:
        case 177:
        case 208:
        case 212:
        case 220:
        case 221:
        case 119:
            ss << "hex=" << read_option_hex(value) << "ascii=\"" << read_option_ascii(value) << "\"";
            return ss.str();
        default:
            ss << "hex=" << read_option_hex(value);
            if (!value.empty()) {
                ss << "ascii=\"" << read_option_ascii(value) << "\"";
            }
            return ss.str();
    }
}

static void print_options(const std::map<uint8_t, std::vector<uint8_t>> &opts) {
    for (const auto &item : opts) {
        const uint8_t code = item.first;
        const auto &value = item.second;

        std::cout << "Option " << static_cast<int>(code)
                  << " (" << option_name(code) << ", len=" << value.size() << "): "
                  << format_option_value(code, value) << '\n';
    }
}

static std::vector<uint8_t> build_dhcp_packet(
    uint32_t xid,
    const uint8_t mac[6],
    DhcpMsgType msg_type,
    uint32_t requested_ip = 0,
    uint32_t server_id = 0,
    bool request_all_options = false) {
    std::vector<uint8_t> buf(sizeof(BootpHeader) + 312, 0);
    auto *header = reinterpret_cast<BootpHeader *>(buf.data());

    header->op = BOOTREQUEST;
    header->htype = HTYPE_ETHER;
    header->hlen = HLEN_ETHER;
    header->xid = htonl(xid);
    header->flags = msg_type == DHCPRELEASE ? 0 : htons(0x8000);
    if (msg_type == DHCPRELEASE) {
        header->ciaddr = requested_ip;
    }
    std::memcpy(header->chaddr, mac, HLEN_ETHER);
    header->cookie = htonl(MAGIC_COOKIE);

    std::vector<uint8_t> opts;

    uint8_t mt = static_cast<uint8_t>(msg_type);
    append_opt(opts, 53, &mt, sizeof(mt));

    std::vector<uint8_t> client_id;
    client_id.push_back(HTYPE_ETHER);
    client_id.insert(client_id.end(), mac, mac + HLEN_ETHER);
    append_opt(opts, 61, client_id.data(), client_id.size());

    if (msg_type == DHCPDISCOVER || msg_type == DHCPREQUEST) {
        if (request_all_options) {
            std::vector<uint8_t> request_list;
            request_list.reserve(254);
            for (int code = 1; code <= 254; ++code) {
                request_list.push_back(static_cast<uint8_t>(code));
            }
            append_opt(opts, 55, request_list.data(), request_list.size());
        } else {
            uint8_t request_list[] = {1, 3, 6, 15, 28, 51, 58, 59, 43};
            append_opt(opts, 55, request_list, sizeof(request_list));
        }
    }

    if (msg_type == DHCPREQUEST) {
        if (requested_ip) append_opt(opts, 50, &requested_ip, sizeof(requested_ip));
        if (server_id) append_opt(opts, 54, &server_id, sizeof(server_id));
    } else if (msg_type == DHCPRELEASE) {
        if (server_id) append_opt(opts, 54, &server_id, sizeof(server_id));
    }

    opts.push_back(255);

    const size_t header_size = sizeof(BootpHeader);
    if (header_size + opts.size() > buf.size()) {
        buf.resize(header_size + opts.size());
    }
    std::memcpy(buf.data() + header_size, opts.data(), opts.size());

    return buf;
}

static bool send_packet(SOCKET sock, const std::vector<uint8_t> &packet, uint32_t dest_ip) {
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(DHCP_SERVER_PORT);
    dest.sin_addr.s_addr = dest_ip ? dest_ip : INADDR_BROADCAST;

    int sent = sendto(
        sock,
        reinterpret_cast<const char *>(packet.data()),
        static_cast<int>(packet.size()),
        0,
        reinterpret_cast<sockaddr *>(&dest),
        sizeof(dest));
    if (sent == SOCKET_ERROR) {
        std::cerr << "sendto failed: WSA " << wsa_error() << "\n";
        return false;
    }

    return true;
}

static bool send_and_receive(
    SOCKET sock,
    const std::vector<uint8_t> &packet,
    uint32_t xid,
    int timeout_sec,
    std::vector<uint8_t> &reply,
    sockaddr_in &from) {
    if (!send_packet(sock, packet, INADDR_BROADCAST)) {
        return false;
    }

    fd_set rfds;
    timeval tv{};
    tv.tv_sec = timeout_sec;

    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);

    int ready = select(0, &rfds, nullptr, nullptr, &tv);
    if (ready == SOCKET_ERROR) {
        std::cerr << "select failed: WSA " << wsa_error() << "\n";
        return false;
    }
    if (ready == 0) {
        return false;
    }

    uint8_t buf[1500]{};
    int from_len = sizeof(from);
    int received = recvfrom(
        sock,
        reinterpret_cast<char *>(buf),
        static_cast<int>(sizeof(buf)),
        0,
        reinterpret_cast<sockaddr *>(&from),
        &from_len);
    if (received == SOCKET_ERROR || received == 0) {
        return false;
    }

    reply.assign(buf, buf + received);
    if (reply.size() >= sizeof(BootpHeader)) {
        auto *header = reinterpret_cast<const BootpHeader *>(reply.data());
        if (ntohl(header->xid) != xid) {
            return false;
        }
    }

    return true;
}

static SOCKET create_dhcp_socket(const NetworkInterface *iface) {
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        std::cerr << "socket failed: WSA " << wsa_error() << "\n";
        return INVALID_SOCKET;
    }

    const char broadcast_enabled = 1;
    if (setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &broadcast_enabled, sizeof(broadcast_enabled)) == SOCKET_ERROR) {
        std::cerr << "setsockopt SO_BROADCAST failed: WSA " << wsa_error() << "\n";
        closesocket(sock);
        return INVALID_SOCKET;
    }

    if (iface && iface->if_index != 0) {
        DWORD outbound_if = htonl(iface->if_index);
        if (setsockopt(
                sock,
                IPPROTO_IP,
                IP_UNICAST_IF,
                reinterpret_cast<const char *>(&outbound_if),
                sizeof(outbound_if)) == SOCKET_ERROR) {
            std::cerr << "setsockopt IP_UNICAST_IF failed for ifIndex "
                      << iface->if_index << ": WSA " << wsa_error() << "\n";
            closesocket(sock);
            return INVALID_SOCKET;
        }
    }

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = INADDR_ANY;
    bind_addr.sin_port = htons(DHCP_CLIENT_PORT);
    if (bind(sock, reinterpret_cast<sockaddr *>(&bind_addr), sizeof(bind_addr)) == SOCKET_ERROR) {
        std::cerr << "bind to UDP port " << DHCP_CLIENT_PORT << " failed: WSA " << wsa_error() << "\n";
        closesocket(sock);
        return INVALID_SOCKET;
    }

    return sock;
}

int main() {
    std::cout << "Simple DHCP test client for Windows.\n";
    std::cout << "Run from an elevated Command Prompt or PowerShell.\n";

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed.\n";
        return 1;
    }

    auto interfaces = enumerate_interfaces();
    size_t selected_index = interfaces.empty() ? 0 : default_interface_index(interfaces);
    print_interfaces(interfaces, selected_index);

    uint8_t fallback_mac[6]{};
    if (interfaces.empty()) {
        std::cerr << "Warning: couldn't detect an adapter MAC, generating a random MAC.\n";
        std::random_device rd;
        for (uint8_t &byte : fallback_mac) {
            byte = static_cast<uint8_t>(rd());
        }
        fallback_mac[0] &= 0xfe;
        fallback_mac[0] |= 0x02;
    } else {
        while (!choose_interface(interfaces, selected_index, false)) {
        }
    }

    const NetworkInterface *selected_iface = interfaces.empty() ? nullptr : &interfaces[selected_index];
    const uint8_t *active_mac = selected_iface ? selected_iface->mac : fallback_mac;

    if (selected_iface) {
        std::cout << "Selected interface: " << selected_iface->name
                  << " ifIndex=" << selected_iface->if_index
                  << " MAC=" << mac_to_str(active_mac) << "\n";
    } else {
        std::cout << "Selected interface: (none) MAC=" << mac_to_str(active_mac) << "\n";
    }

    SOCKET sock = create_dhcp_socket(selected_iface);
    if (sock == INVALID_SOCKET) {
        WSACleanup();
        return 1;
    }

    uint32_t last_xid = 0;
    uint32_t offered_ip = 0;
    uint32_t offered_server = 0;
    uint32_t leased_ip = 0;
    uint32_t lease_server = 0;
    bool request_all_options = false;

    while (true) {
        std::cout << "\nCurrent interface: ";
        if (selected_iface) {
            std::cout << selected_iface->name << " ifIndex=" << selected_iface->if_index;
        } else {
            std::cout << "(none)";
        }
        std::cout << " MAC=" << mac_to_str(active_mac) << "\n";
        if (leased_ip) {
            std::cout << "Stored lease: " << ip_to_str(leased_ip);
            if (lease_server) {
                std::cout << " from " << ip_to_str(lease_server);
            }
            std::cout << "\n";
        }
        std::cout << "Option request mode: "
                  << (request_all_options ? "all options 1-254" : "default")
                  << "\n";
        std::cout << "1) Send DHCPDISCOVER\n"
                  << "2) Send DHCPREQUEST for offered IP\n"
                  << "3) Send DHCPRELEASE for leased IP\n"
                  << "4) Toggle option request mode\n"
                  << "5) Change interface\n"
                  << "6) Quit\n"
                  << "Choose: ";

        int choice = 0;
        if (!(std::cin >> choice)) break;
        if (choice == 6) break;

        if (choice == 1) {
            std::random_device rd;
            last_xid = rd();

            auto packet = build_dhcp_packet(last_xid, active_mac, DHCPDISCOVER, 0, 0, request_all_options);
            std::vector<uint8_t> reply;
            sockaddr_in from{};

            std::cout << "Sending DHCPDISCOVER (xid=" << last_xid << ")...\n";
            bool got = send_and_receive(sock, packet, last_xid, 5, reply, from);
            if (!got) {
                std::cout << "No reply received.\n";
                continue;
            }

            std::cout << "Reply from " << ip_to_str(from.sin_addr.s_addr) << " size=" << reply.size() << "\n";
            if (reply.size() < sizeof(BootpHeader)) {
                std::cout << "Reply too small.\n";
                continue;
            }

            auto *header = reinterpret_cast<const BootpHeader *>(reply.data());
            std::cout << "yiaddr: " << ip_to_str(header->yiaddr) << "\n";

            const size_t options_offset = sizeof(BootpHeader);
            if (reply.size() <= options_offset) {
                std::cout << "No options.\n";
                continue;
            }

            auto opts = parse_options(reply.data() + options_offset, reply.size() - options_offset);
            print_options(opts);

            auto server = opts.find(54);
            if (server != opts.end() && server->second.size() >= sizeof(offered_server)) {
                std::memcpy(&offered_server, server->second.data(), sizeof(offered_server));
            }
            offered_ip = header->yiaddr;
            if (offered_ip) {
                std::cout << "Stored offered IP " << ip_to_str(offered_ip) << "\n";
            }
        } else if (choice == 2) {
            if (!offered_ip) {
                std::cout << "No offered IP stored. Enter offered IP (a.b.c.d): ";
                std::string text;
                std::cin >> text;
                if (!parse_ipv4(text, offered_ip)) {
                    std::cout << "Invalid IP.\n";
                    continue;
                }
            }

            if (!offered_server) {
                std::cout << "No server id stored. Enter server IP (a.b.c.d): ";
                std::string text;
                std::cin >> text;
                if (!parse_ipv4(text, offered_server)) {
                    std::cout << "Invalid IP.\n";
                    continue;
                }
            }

            std::random_device rd;
            last_xid = rd();

            auto packet = build_dhcp_packet(last_xid, active_mac, DHCPREQUEST, offered_ip, offered_server, request_all_options);
            std::vector<uint8_t> reply;
            sockaddr_in from{};

            std::cout << "Sending DHCPREQUEST (xid=" << last_xid << ")...\n";
            bool got = send_and_receive(sock, packet, last_xid, 5, reply, from);
            if (!got) {
                std::cout << "No reply received.\n";
                continue;
            }

            std::cout << "Reply from " << ip_to_str(from.sin_addr.s_addr) << " size=" << reply.size() << "\n";
            if (reply.size() < sizeof(BootpHeader)) {
                std::cout << "Reply too small.\n";
                continue;
            }

            auto *header = reinterpret_cast<const BootpHeader *>(reply.data());
            std::cout << "yiaddr: " << ip_to_str(header->yiaddr) << "\n";

            const size_t options_offset = sizeof(BootpHeader);
            auto opts = parse_options(reply.data() + options_offset, reply.size() - options_offset);
            print_options(opts);

            auto message_type = opts.find(53);
            if (message_type != opts.end() && !message_type->second.empty()) {
                uint8_t type = message_type->second[0];
                if (type == DHCPACK) {
                    std::cout << "Received DHCPACK: lease granted.\n";
                    leased_ip = header->yiaddr ? header->yiaddr : offered_ip;
                    lease_server = offered_server;
                    auto server = opts.find(54);
                    if (server != opts.end() && server->second.size() >= sizeof(lease_server)) {
                        std::memcpy(&lease_server, server->second.data(), sizeof(lease_server));
                    }
                    if (leased_ip) {
                        std::cout << "Stored leased IP " << ip_to_str(leased_ip) << "\n";
                    }
                } else if (type == DHCPNAK) {
                    std::cout << "Received DHCPNAK: request refused.\n";
                }
            }
        } else if (choice == 3) {
            if (!leased_ip) {
                std::cout << "No leased IP stored. Enter leased IP to release (a.b.c.d): ";
                std::string text;
                std::cin >> text;
                if (!parse_ipv4(text, leased_ip)) {
                    std::cout << "Invalid IP.\n";
                    leased_ip = 0;
                    continue;
                }
            }

            if (!lease_server) {
                lease_server = offered_server;
            }
            if (!lease_server) {
                std::cout << "No DHCP server id stored. Enter server IP (a.b.c.d): ";
                std::string text;
                std::cin >> text;
                if (!parse_ipv4(text, lease_server)) {
                    std::cout << "Invalid IP.\n";
                    lease_server = 0;
                    continue;
                }
            }

            std::random_device rd;
            last_xid = rd();

            auto packet = build_dhcp_packet(last_xid, active_mac, DHCPRELEASE, leased_ip, lease_server);
            std::cout << "Sending DHCPRELEASE for " << ip_to_str(leased_ip)
                      << " to " << ip_to_str(lease_server)
                      << " (xid=" << last_xid << ")...\n";
            if (send_packet(sock, packet, lease_server)) {
                std::cout << "DHCPRELEASE sent. Servers usually do not reply to release messages.\n";
                leased_ip = 0;
                lease_server = 0;
                offered_ip = 0;
                offered_server = 0;
            }
        } else if (choice == 4) {
            request_all_options = !request_all_options;
            std::cout << "Option request mode set to "
                      << (request_all_options ? "all options 1-254" : "default")
                      << ".\n";
        } else if (choice == 5) {
            if (interfaces.empty()) {
                std::cout << "No interfaces are available to select.\n";
                continue;
            }

            std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
            size_t new_index = selected_index;
            if (!choose_interface(interfaces, new_index, true)) {
                continue;
            }
            if (new_index == selected_index) {
                std::cout << "Keeping current interface.\n";
                continue;
            }

            const NetworkInterface *new_iface = &interfaces[new_index];
            SOCKET new_sock = create_dhcp_socket(new_iface);
            if (new_sock == INVALID_SOCKET) {
                std::cout << "Interface change failed; keeping previous interface.\n";
                continue;
            }

            closesocket(sock);
            sock = new_sock;
            selected_index = new_index;
            selected_iface = new_iface;
            active_mac = selected_iface->mac;
            offered_ip = 0;
            offered_server = 0;
            leased_ip = 0;
            lease_server = 0;
            std::cout << "Selected interface: " << selected_iface->name
                      << " ifIndex=" << selected_iface->if_index
                      << " MAC=" << mac_to_str(active_mac) << "\n";
        }
    }

    closesocket(sock);
    WSACleanup();
    return 0;
}
