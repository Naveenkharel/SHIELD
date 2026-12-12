#include <iostream>
#include <string>
#include <sstream>
#include <iomanip>
#include <vector>
#include <array>
#include <cstring>
#include <cstdlib>
#include <cerrno>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>

#include "shield/sim_controller.h"

using namespace ns3;

// ===================================================================
// Minimal JSON helpers – no library dependency
// ===================================================================

static std::string GetJsonStringValue(const std::string& json, const std::string& key)
{
    std::string search = "\"" + key + "\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return "";
    pos += search.length();

    while (pos < json.length() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t')) ++pos;
    if (pos >= json.length() || json[pos] != '"') return "";
    ++pos;

    size_t end = json.find('"', pos);
    if (end == std::string::npos) return "";
    return json.substr(pos, end - pos);
}

// Number after "key": (flat JSON). Returns def when the key is absent.
static double GetJsonNumber(const std::string& json, const std::string& key, double def)
{
    std::string search = "\"" + key + "\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return def;
    pos += search.length();
    while (pos < json.length() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t')) ++pos;
    if (pos >= json.length()) return def;
    if (json.compare(pos, 4, "true") == 0) return 1.0;
    if (json.compare(pos, 5, "false") == 0) return 0.0;
    if (json.compare(pos, 4, "null") == 0) return def;
    try { return std::stod(json.substr(pos)); } catch (...) { return def; }
}

static EpisodeConfig ParseEpisodeConfig(const std::string& j)
{
    EpisodeConfig c;
    c.entry          = static_cast<int>(GetJsonNumber(j, "entry", -1));
    c.target         = static_cast<int>(GetJsonNumber(j, "target", -1));
    c.flavor         = static_cast<int>(GetJsonNumber(j, "flavor", -1));
    c.intensity      = GetJsonNumber(j, "intensity", -1);
    c.attackStart    = GetJsonNumber(j, "attack_start", -1);
    c.attackDuration = GetJsonNumber(j, "attack_duration", -1);
    c.attack         = static_cast<int>(GetJsonNumber(j, "attack", -1));
    c.flash          = static_cast<int>(GetJsonNumber(j, "flash", -1));
    c.flashStart     = GetJsonNumber(j, "flash_start", -1);
    c.flashDuration  = GetJsonNumber(j, "flash_duration", -1);
    c.steps          = static_cast<int>(GetJsonNumber(j, "steps", -1));
    c.fastTier       = static_cast<int>(GetJsonNumber(j, "fast_tier", -1));
    c.trace          = static_cast<int>(GetJsonNumber(j, "trace", 0));
    c.attackPattern  = static_cast<int>(GetJsonNumber(j, "attack_pattern", 0));
    c.pAttack        = GetJsonNumber(j, "p_attack", c.pAttack);
    c.pFlash         = GetJsonNumber(j, "p_flash", c.pFlash);
    return c;
}

static std::string SerializeInfo(const StepInfo& i)
{
    std::ostringstream o;
    o << std::setprecision(6)
      << "{\"t\":" << i.t
      << ",\"legit_frac\":" << i.legitFrac
      << ",\"victim_load\":" << i.victimLoad
      << ",\"queue\":" << i.queue
      << ",\"action_cost\":" << i.actionCost
      << ",\"false_positives\":" << i.falsePositives
      << ",\"fast_tier_engaged\":" << i.fastTierEngaged
      << ",\"reroute_requested\":" << i.rerouteRequested
      << ",\"reroute_accepted\":" << i.rerouteAccepted
      << ",\"attack_active\":" << (i.attackActive ? "true" : "false")
      << ",\"flash_active\":" << (i.flashActive ? "true" : "false")
      << ",\"legit_delay_ms\":" << i.legitDelayMs
      << ",\"legit_sent\":" << i.legitSent
      << ",\"legit_deliv\":" << i.legitDeliv
      << ",\"attack_sent\":" << i.attackSent
      << ",\"attack_deliv\":" << i.attackDeliv
      << ",\"attack_mitigated\":" << i.attackMitigated
      << ",\"legit_mitigated\":" << i.legitMitigated;
    if (i.trace)
    {
        auto vec = [&o](const std::vector<uint32_t>& v) {
            o << "[";
            for (size_t k = 0; k < v.size(); ++k)
                o << (k ? "," : "") << (v[k] == UINT32_MAX ? -1 : static_cast<int64_t>(v[k]));
            o << "]";
        };
        auto links = [&o](const std::map<std::pair<uint32_t, uint32_t>, uint64_t>& m) {
            o << "{";
            bool first = true;
            for (const auto& kv : m)
            {
                o << (first ? "" : ",") << "\"" << kv.first.first << "-" << kv.first.second
                  << "\":" << kv.second;
                first = false;
            }
            o << "}";
        };
        o << ",\"reroute_routers\":";  vec(i.rerouteRouters);
        o << ",\"next_hops\":";        vec(i.nextHops);
        o << ",\"legit_links\":";      links(i.legitLinks);
        o << ",\"attack_links\":";     links(i.attackLinks);
    }
    o << "}";
    return o.str();
}

static std::string SerializeSummary(const EpisodeSummary& s)
{
    std::ostringstream o;
    o << std::setprecision(6)
      << "{\"entry\":" << s.entry << ",\"target\":" << s.target
      << ",\"flavor\":" << s.flavor
      << ",\"pattern\":" << s.pattern
      << ",\"attack\":" << (s.attack ? "true" : "false")
      << ",\"flash\":" << (s.flash ? "true" : "false")
      << ",\"intensity\":" << s.intensity
      << ",\"detection_rate\":" << s.detectionRate
      << ",\"false_positive_rate\":" << s.falsePositiveRate
      << ",\"survival\":" << s.survival
      << ",\"legit_delivered\":" << s.legitDelivered
      << ",\"attack_reached\":" << s.attackReached
      << ",\"legit_delay_ms\":" << s.meanLegitDelayMs
      << ",\"mttd_fast_ms\":" << s.mttdFastMs
      << ",\"mtt_marl_ms\":" << s.mttMarlMs
      << ",\"fast_tier_triggers\":" << s.fastTierTriggers
      << ",\"total_reward\":" << s.totalReward << "}";
    return o.str();
}

static std::array<int, 14> ParseStepActions(const std::string& json)
{
    std::array<int, 14> actions{};

    // Find "actions" key, then the '[' after it (allow spaces/newlines in between)
    std::string search = "\"actions\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return actions;
    pos += search.length();

    // Skip whitespace and the ':'
    while (pos < json.length() &&
           (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n' || json[pos] == ':'))
        ++pos;

    // Now pos must point at '['
    if (pos >= json.length() || json[pos] != '[') return actions;
    ++pos;

    for (uint32_t i = 0; i < 14; ++i)
    {
        // Skip whitespace and commas
        while (pos < json.length() &&
               (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n' || json[pos] == ','))
            ++pos;

        if (pos >= json.length() || json[pos] == ']') break;

        size_t end = json.find_first_of(",]", pos);
        if (end == std::string::npos) break;

        std::string num = json.substr(pos, end - pos);
        // trim trailing whitespace
        while (!num.empty() && (num.back() == ' ' || num.back() == '\t'))
            num.pop_back();

        if (!num.empty())
            actions[i] = std::stoi(num);

        pos = end;
    }
    return actions;
}


static std::vector<int> ParseFlavors(const std::string& json)
{
    std::vector<int> flavors;
    std::string search = "\"flavors\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return flavors;   // empty = "use default"
    pos += search.length();
    while (pos < json.length() &&
           (json[pos]==' '||json[pos]=='\t'||json[pos]=='\n'||json[pos]==':')) ++pos;
    if (pos >= json.length() || json[pos] != '[') return flavors;
    ++pos;

    while (pos < json.length())
    {
        while (pos < json.length() &&
               (json[pos]==' '||json[pos]=='\t'||json[pos]=='\n'||json[pos]==',')) ++pos;
        if (pos >= json.length() || json[pos] == ']') break;
        size_t end = json.find_first_of(",]", pos);
        if (end == std::string::npos) break;
        std::string num = json.substr(pos, end - pos);
        while (!num.empty() && (num.back()==' '||num.back()=='\t')) num.pop_back();
        if (!num.empty()) flavors.push_back(std::stoi(num));
        pos = end;
    }
    return flavors;
}

static std::string SerializeObs(const std::vector<std::vector<double>>& obs)
{
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(6);
    oss << "[";
    for (uint32_t i = 0; i < obs.size(); ++i)
    {
        if (i > 0) oss << ",";
        oss << "[";
        for (uint32_t j = 0; j < obs[i].size(); ++j)
        {
            if (j > 0) oss << ",";
            oss << obs[i][j];
        }
        oss << "]";
    }
    oss << "]";
    return oss.str();
}

// ===================================================================
// Idle timeout constant
// ===================================================================
constexpr int IDLE_TIMEOUT_SECONDS = 300;

// ===================================================================
// Read one newline-delimited line.
// Returns: 1 = line received, 0 = EOF, -1 = error/timeout.
// ===================================================================
static int ReadLine(int fd, std::string& out)
{
    out.clear();
    char ch;
    ssize_t n;
    while ((n = read(fd, &ch, 1)) > 0)
    {
        if (ch == '\n')
            return 1;
        out += ch;
    }

    if (n == 0)
        return 0;

    return -1;
}

// ===================================================================
// Serve one client. Returns true when server should continue accepting.
// ===================================================================
static bool ServeClient(int client_fd)
{
    SimController controller;
    bool hasBeenReset = false;
    bool running = true;

    while (running)
    {
        std::string line;
        int status = ReadLine(client_fd, line);

        if (status == 0)
        {
            std::cout << "Client disconnected unexpectedly (EOF).\n";
            break;
        }
        else if (status < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                std::cout << "Client disconnected unexpectedly (idle timeout).\n";
            else
                std::cout << "Client disconnected unexpectedly (socket error: "
                          << strerror(errno) << ").\n";
            break;
        }

        if (line.empty())
            continue;

        std::string cmd = GetJsonStringValue(line, "cmd");
        if (cmd != "step" || ShieldVerbose())
            std::cout << "Received: " << cmd << std::endl;

        if (cmd == "reset")
        {
             auto flavors = ParseFlavors(line);
            if (!flavors.empty())
                controller.SetAllowedFlavors(flavors);

            auto obs = controller.Reset(ParseEpisodeConfig(line));
            hasBeenReset = true;
            std::string response = "{\"obs\":" + SerializeObs(obs) + "}\n";
            write(client_fd, response.c_str(), response.length());
            std::cout << "Sent reset response." << std::endl;
        }
        else if (cmd == "step")
        {
            if (!hasBeenReset)
            {
                std::string err = "{\"error\":\"step called before reset\"}\n";
                write(client_fd, err.c_str(), err.length());
                std::cout << "Sent error: step before reset." << std::endl;
                continue;
            }

            auto actionsArr = ParseStepActions(line);
            std::vector<int> actionsVec(actionsArr.begin(), actionsArr.end());
            auto result = controller.StepOnce(actionsVec);

            std::string response = "{\"obs\":" + SerializeObs(result.obs) +
                                   ",\"reward\":" + std::to_string(result.reward) +
                                   ",\"done\":" + (result.done ? "true" : "false") +
                                   ",\"info\":" + SerializeInfo(result.info);
            if (result.done)
                response += ",\"episode\":" + SerializeSummary(controller.LastSummary());
            response += "}\n";
            write(client_fd, response.c_str(), response.length());
            if (ShieldVerbose())
                std::cout << "Step reward=" << result.reward << " done=" << result.done << std::endl;

            if (result.done)
                hasBeenReset = false;
        }
        else if (cmd == "close")
        {
            std::string response = "{\"status\":\"closing\"}\n";
            write(client_fd, response.c_str(), response.length());
            running = false;
        }
        else
        {
            std::string response = "{\"error\":\"unknown command\"}\n";
            write(client_fd, response.c_str(), response.length());
        }
    }

    close(client_fd);
    return true;
}

// ===================================================================
// Main server
// ===================================================================
int main(int argc, char* argv[])
{
    int port = 9999;

    // Simple command-line port parsing
    if (argc > 1)
    {
        if (std::string(argv[1]) == "--port")
        {
            if (argc < 3)
            {
                std::cerr << "Usage: " << argv[0] << " [--port PORT]\n";
                return EXIT_FAILURE;
            }
            port = std::atoi(argv[2]);
            if (port <= 0 || port > 65535)
            {
                std::cerr << "Invalid port: " << argv[2] << "\n";
                return EXIT_FAILURE;
            }
        }
        else
        {
            std::cerr << "Unknown argument: " << argv[1] << "\n";
            return EXIT_FAILURE;
        }
    }

    int server_fd;
    struct sockaddr_in address;
    int opt = 1;

    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0)
    {
        perror("socket failed");
        return EXIT_FAILURE;
    }

    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)))
    {
        perror("setsockopt");
        return EXIT_FAILURE;
    }

    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(port);

    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) < 0)
    {
        perror("bind failed");
        return EXIT_FAILURE;
    }

    if (listen(server_fd, 5) < 0)
    {
        perror("listen");
        return EXIT_FAILURE;
    }

    std::cout << "TCP bridge server listening on port " << port << std::endl;

    bool keepRunning = true;
    while (keepRunning)
    {
        socklen_t addrlen = sizeof(address);
        int client_fd = accept(server_fd, (struct sockaddr*)&address, &addrlen);
        if (client_fd < 0)
        {
            perror("accept");
            break;
        }

        struct timeval tv;
        tv.tv_sec = IDLE_TIMEOUT_SECONDS;
        tv.tv_usec = 0;
        setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        std::cout << "Client connected." << std::endl;
        keepRunning = ServeClient(client_fd);
    }

    close(server_fd);
    std::cout << "Server shut down." << std::endl;
    return 0;
}