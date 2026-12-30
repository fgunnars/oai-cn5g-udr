/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * LCS Privacy MML command handler — parses ITU-T Z.301 style MML commands
 * and executes them via the existing udr_app handle_* methods.
 */

#ifndef LCS_MML_HANDLER_HPP
#define LCS_MML_HANDLER_HPP

#include <map>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace oai::udr::app {

class udr_app;

struct MmlCommand {
  std::string cmd;
  std::map<std::string, std::string> params;
};

class lcs_mml_handler {
 public:
  explicit lcs_mml_handler(udr_app* app);

  static MmlCommand parse(const std::string& line);
  static bool is_valid_imsi(const std::string& imsi);
  std::string execute(const MmlCommand& cmd);
  std::string execute_all(const std::string& body);

 private:
  udr_app* m_app;

  std::string execute_hglce(const std::string& imsi);
  std::string execute_hglci(const MmlCommand& cmd);
  std::string execute_hglcm(const MmlCommand& cmd);
  std::string execute_hglcd(const MmlCommand& cmd);

  static nlohmann::json build_lcs_json(const MmlCommand& cmd,
                                        std::string& error);
  static std::string format_as_mml(const std::string& imsi,
                                    const nlohmann::json& data);

  static const std::map<std::string, std::string> MML_TO_ENUM;
  static const std::map<std::string, std::string> ENUM_TO_MML;
};

}  // namespace oai::udr::app

#endif  // LCS_MML_HANDLER_HPP
