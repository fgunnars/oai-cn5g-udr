/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * LCS Privacy MML command handler implementation.
 */

#include "lcs_mml_handler.hpp"

#include <algorithm>
#include <regex>
#include <sstream>

#include "logger.hpp"
#include "udr_app.hpp"

namespace oai::udr::app {

const std::map<std::string, std::string> lcs_mml_handler::MML_TO_ENUM = {
    {"NOT_ALLOWED", "LOCATION_NOT_ALLOWED"},
    {"ALLOWED_NO_NOTIF", "LOCATION_ALLOWED_WITHOUT_NOTIFICATION"},
    {"ALLOWED_WITH_NOTIF", "LOCATION_ALLOWED_WITH_NOTIFICATION"},
    {"ALLOWED_NO_RESP", "LOCATION_ALLOWED_WITHOUT_RESPONSE"},
    {"RESTRICTED_NO_RESP", "LOCATION_RESTRICTED_WITHOUT_RESPONSE"},
};

const std::map<std::string, std::string> lcs_mml_handler::ENUM_TO_MML = {
    {"LOCATION_NOT_ALLOWED", "NOT_ALLOWED"},
    {"LOCATION_ALLOWED_WITHOUT_NOTIFICATION", "ALLOWED_NO_NOTIF"},
    {"LOCATION_ALLOWED_WITH_NOTIFICATION", "ALLOWED_WITH_NOTIF"},
    {"LOCATION_ALLOWED_WITHOUT_RESPONSE", "ALLOWED_NO_RESP"},
    {"LOCATION_RESTRICTED_WITHOUT_RESPONSE", "RESTRICTED_NO_RESP"},
};

lcs_mml_handler::lcs_mml_handler(udr_app* app) : m_app(app) {}

//------------------------------------------------------------------------------
bool lcs_mml_handler::is_valid_imsi(const std::string& imsi) {
  if (imsi.size() < 5 || imsi.size() > 15) return false;
  for (char c : imsi) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

//------------------------------------------------------------------------------
MmlCommand lcs_mml_handler::parse(const std::string& line) {
  MmlCommand result;
  std::string trimmed = line;

  // Trim whitespace
  trimmed.erase(0, trimmed.find_first_not_of(" \t\r\n"));
  trimmed.erase(trimmed.find_last_not_of(" \t\r\n;") + 1);

  auto colon = trimmed.find(':');
  if (colon == std::string::npos) {
    result.cmd = trimmed;
    return result;
  }

  result.cmd = trimmed.substr(0, colon);
  std::string param_str = trimmed.substr(colon + 1);

  // Split on comma followed by uppercase letter: ,(?=[A-Z])
  std::regex split_re(",(?=[A-Z])");
  std::sregex_token_iterator it(param_str.begin(), param_str.end(),
                                 split_re, -1);
  std::sregex_token_iterator end;

  for (; it != end; ++it) {
    std::string token = *it;
    auto eq = token.find('=');
    if (eq != std::string::npos) {
      std::string key = token.substr(0, eq);
      std::string val = token.substr(eq + 1);
      // Trim
      key.erase(0, key.find_first_not_of(" \t"));
      key.erase(key.find_last_not_of(" \t") + 1);
      val.erase(0, val.find_first_not_of(" \t"));
      val.erase(val.find_last_not_of(" \t") + 1);
      result.params[key] = val;
    }
  }

  return result;
}

//------------------------------------------------------------------------------
nlohmann::json lcs_mml_handler::build_lcs_json(const MmlCommand& cmd,
                                                 std::string& error) {
  auto it_action = cmd.params.find("PRIVACTION");
  std::string action_short =
      (it_action != cmd.params.end()) ? it_action->second : "ALLOWED_WITH_NOTIF";

  auto it_enum = MML_TO_ENUM.find(action_short);
  if (it_enum == MML_TO_ENUM.end()) {
    error = "unknown PRIVACTION '" + action_short + "'";
    return {};
  }
  std::string action_enum = it_enum->second;

  auto it_client = cmd.params.find("LCSCLIENTID");
  std::string client_id = (it_client != cmd.params.end()) ? it_client->second : "";

  nlohmann::json entry = {
      {"lcsClientId", client_id},
      {"privacyCheckRelatedAction", action_enum}};

  auto it_period = cmd.params.find("VALIDPERIOD");
  if (it_period != cmd.params.end()) {
    auto slash = it_period->second.find('/');
    if (slash != std::string::npos) {
      entry["validTimePeriod"] = {
          {"startTime", it_period->second.substr(0, slash)},
          {"endTime", it_period->second.substr(slash + 1)}};
    }
  }

  nlohmann::json data = {
      {"lpi", {{"locationPrivacyInd", action_enum}}},
      {"unrelatedClass",
       {{"nonExternalUnrelatedClass",
         {{"lcsClientNonExternals", nlohmann::json::array({entry})}}}}}};

  error.clear();
  return data;
}

//------------------------------------------------------------------------------
std::string lcs_mml_handler::format_as_mml(const std::string& imsi,
                                             const nlohmann::json& data) {
  std::ostringstream out;
  out << "HGLCE:IMSI=" << imsi << " — EXECUTED";

  if (data.contains("lpi") && data["lpi"].contains("locationPrivacyInd")) {
    out << "\n  LPI: " << data["lpi"]["locationPrivacyInd"].get<std::string>();
  }

  if (data.contains("unrelatedClass") &&
      data["unrelatedClass"].contains("nonExternalUnrelatedClass")) {
    auto& nec = data["unrelatedClass"]["nonExternalUnrelatedClass"];
    if (nec.contains("lcsClientNonExternals") &&
        nec["lcsClientNonExternals"].is_array()) {
      for (auto& c : nec["lcsClientNonExternals"]) {
        std::string action = c.value("privacyCheckRelatedAction", "");
        auto it_mml = ENUM_TO_MML.find(action);
        std::string action_short =
            (it_mml != ENUM_TO_MML.end()) ? it_mml->second : action;

        out << "\n  NONEXT: lcsClientId="
            << c.value("lcsClientId", "")
            << ", action=" << action_short;

        if (c.contains("validTimePeriod")) {
          out << ", validPeriod="
              << c["validTimePeriod"].value("startTime", "") << "/"
              << c["validTimePeriod"].value("endTime", "");
        }
      }
    }
  }

  if (data.contains("unrelatedClass") &&
      data["unrelatedClass"].contains("externalUnrelatedClass")) {
    auto& ec = data["unrelatedClass"]["externalUnrelatedClass"];
    if (ec.contains("lcsClientExternals") &&
        ec["lcsClientExternals"].is_array()) {
      for (auto& c : ec["lcsClientExternals"]) {
        std::string action = c.value("privacyCheckRelatedAction", "");
        auto it_mml = ENUM_TO_MML.find(action);
        std::string action_short =
            (it_mml != ENUM_TO_MML.end()) ? it_mml->second : action;

        out << "\n  EXT: lcsClientId="
            << c.value("lcsClientId", "")
            << ", action=" << action_short;
      }
    }
  }

  return out.str();
}

//------------------------------------------------------------------------------
std::string lcs_mml_handler::execute_hglce(const std::string& imsi) {
  std::string ue_id = "imsi-" + imsi;
  nlohmann::json response_data;
  uint32_t code = 0;

  m_app->handle_query_lcs_privacy_data(ue_id, response_data, code);

  if (code == 200) {
    return format_as_mml(imsi, response_data);
  }
  return "HGLCE:IMSI=" + imsi + " — NOT FOUND";
}

//------------------------------------------------------------------------------
std::string lcs_mml_handler::execute_hglci(const MmlCommand& cmd) {
  auto it_imsi = cmd.params.find("IMSI");
  if (it_imsi == cmd.params.end()) {
    return "HGLCI — FAULT: IMSI parameter required";
  }
  std::string imsi = it_imsi->second;
  std::string ue_id = "imsi-" + imsi;

  std::string error;
  nlohmann::json data = build_lcs_json(cmd, error);
  if (!error.empty()) {
    return "HGLCI:IMSI=" + imsi + " — FAULT: " + error;
  }

  nlohmann::json response_data;
  uint32_t code = 0;
  m_app->handle_create_lcs_privacy_data(ue_id, data, response_data, code);

  if (code == 201) {
    return "HGLCI:IMSI=" + imsi + " — EXECUTED (created)";
  }
  return "HGLCI:IMSI=" + imsi + " — FAULT: store failed";
}

//------------------------------------------------------------------------------
std::string lcs_mml_handler::execute_hglcm(const MmlCommand& cmd) {
  auto it_imsi = cmd.params.find("IMSI");
  if (it_imsi == cmd.params.end()) {
    return "HGLCM — FAULT: IMSI parameter required";
  }
  std::string imsi = it_imsi->second;
  std::string ue_id = "imsi-" + imsi;

  std::string error;
  nlohmann::json new_data = build_lcs_json(cmd, error);
  if (!error.empty()) {
    return "HGLCM:IMSI=" + imsi + " — FAULT: " + error;
  }

  // Read existing profile
  nlohmann::json existing;
  uint32_t query_code = 0;
  m_app->handle_query_lcs_privacy_data(ue_id, existing, query_code);

  nlohmann::json merged = new_data;

  if (query_code == 200) {
    // Merge lcsClientNonExternals by lcsClientId
    nlohmann::json nec_list = nlohmann::json::array();

    if (existing.contains("unrelatedClass") &&
        existing["unrelatedClass"].contains("nonExternalUnrelatedClass") &&
        existing["unrelatedClass"]["nonExternalUnrelatedClass"]
            .contains("lcsClientNonExternals")) {
      nec_list = existing["unrelatedClass"]["nonExternalUnrelatedClass"]
                     ["lcsClientNonExternals"];
    }

    auto& new_entries =
        new_data["unrelatedClass"]["nonExternalUnrelatedClass"]
                ["lcsClientNonExternals"];

    for (auto& new_entry : new_entries) {
      std::string new_id = new_entry.value("lcsClientId", "");
      bool found = false;
      for (auto& existing_entry : nec_list) {
        if (existing_entry.value("lcsClientId", "") == new_id) {
          existing_entry = new_entry;
          found = true;
          break;
        }
      }
      if (!found) {
        nec_list.push_back(new_entry);
      }
    }

    // Build merged profile preserving existing lpi if present
    merged["lpi"] = existing.value("lpi", new_data["lpi"]);
    merged["unrelatedClass"]["nonExternalUnrelatedClass"]
          ["lcsClientNonExternals"] = nec_list;

    if (existing.contains("plmnOperatorClasses")) {
      merged["plmnOperatorClasses"] = existing["plmnOperatorClasses"];
    }
  }

  nlohmann::json response_data;
  uint32_t code = 0;
  m_app->handle_create_lcs_privacy_data(ue_id, merged, response_data, code);

  if (code == 201) {
    return "HGLCM:IMSI=" + imsi + " — EXECUTED (merged)";
  }
  return "HGLCM:IMSI=" + imsi + " — FAULT: store failed";
}

//------------------------------------------------------------------------------
std::string lcs_mml_handler::execute_hglcd(const MmlCommand& cmd) {
  auto it_imsi = cmd.params.find("IMSI");
  if (it_imsi == cmd.params.end()) {
    return "HGLCD — FAULT: IMSI parameter required";
  }
  std::string imsi = it_imsi->second;
  std::string ue_id = "imsi-" + imsi;

  auto it_client = cmd.params.find("LCSCLIENTID");

  if (it_client == cmd.params.end()) {
    // Full delete
    nlohmann::json response_data;
    uint32_t code = 0;
    m_app->handle_delete_lcs_privacy_data(ue_id, response_data, code);
    if (code == 204) {
      return "HGLCD:IMSI=" + imsi + " — EXECUTED";
    }
    return "HGLCD:IMSI=" + imsi + " — NOT FOUND";
  }

  // Targeted delete: remove one client entry
  std::string client_id = it_client->second;

  nlohmann::json existing;
  uint32_t query_code = 0;
  m_app->handle_query_lcs_privacy_data(ue_id, existing, query_code);

  if (query_code != 200) {
    return "HGLCD:IMSI=" + imsi + ",LCSCLIENTID=" + client_id + " — NOT FOUND";
  }

  if (existing.contains("unrelatedClass") &&
      existing["unrelatedClass"].contains("nonExternalUnrelatedClass") &&
      existing["unrelatedClass"]["nonExternalUnrelatedClass"]
          .contains("lcsClientNonExternals")) {
    auto& arr = existing["unrelatedClass"]["nonExternalUnrelatedClass"]
                        ["lcsClientNonExternals"];
    size_t before = arr.size();

    nlohmann::json filtered = nlohmann::json::array();
    for (auto& c : arr) {
      if (c.value("lcsClientId", "") != client_id) {
        filtered.push_back(c);
      }
    }

    if (filtered.size() < before) {
      existing["unrelatedClass"]["nonExternalUnrelatedClass"]
              ["lcsClientNonExternals"] = filtered;

      nlohmann::json response_data;
      uint32_t code = 0;
      m_app->handle_create_lcs_privacy_data(
          ue_id, existing, response_data, code);
      return "HGLCD:IMSI=" + imsi + ",LCSCLIENTID=" + client_id +
             " — EXECUTED";
    }
  }

  return "HGLCD:IMSI=" + imsi + ",LCSCLIENTID=" + client_id + " — NOT FOUND";
}

//------------------------------------------------------------------------------
std::string lcs_mml_handler::execute(const MmlCommand& cmd) {
  std::string upper_cmd = cmd.cmd;
  std::transform(upper_cmd.begin(), upper_cmd.end(), upper_cmd.begin(),
                 ::toupper);

  auto it_imsi = cmd.params.find("IMSI");
  if (it_imsi != cmd.params.end() && !is_valid_imsi(it_imsi->second)) {
    return upper_cmd + " — FAULT: invalid IMSI '" + it_imsi->second +
           "' (must be 5-15 digits)";
  }

  if (upper_cmd == "HGLCE") {
    if (it_imsi == cmd.params.end()) {
      return "HGLCE — FAULT: IMSI parameter required";
    }
    return execute_hglce(it_imsi->second);
  }
  if (upper_cmd == "HGLCI") return execute_hglci(cmd);
  if (upper_cmd == "HGLCM") return execute_hglcm(cmd);
  if (upper_cmd == "HGLCD") return execute_hglcd(cmd);

  return upper_cmd + " — FAULT: unknown command";
}

//------------------------------------------------------------------------------
std::string lcs_mml_handler::execute_all(const std::string& body) {
  std::istringstream stream(body);
  std::string line;
  std::ostringstream result;
  bool first = true;

  while (std::getline(stream, line)) {
    // Skip empty lines
    std::string trimmed = line;
    trimmed.erase(0, trimmed.find_first_not_of(" \t\r\n"));
    trimmed.erase(trimmed.find_last_not_of(" \t\r\n") + 1);
    if (trimmed.empty()) continue;

    if (!first) result << "\n";
    first = false;

    MmlCommand cmd = parse(trimmed);
    result << execute(cmd);
  }

  return result.str();
}

}  // namespace oai::udr::app
