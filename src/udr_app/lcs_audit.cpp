/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "lcs_audit.hpp"

#include <functional>

#include "logger.hpp"

namespace oai::udr::app {

static std::string hash_ue_id(const std::string& ue_id) {
  size_t h = std::hash<std::string>{}(ue_id);
  char buf[17];
  snprintf(buf, sizeof(buf), "%016zx", h);
  return std::string(buf);
}

void lcs_audit::log_write(const std::string& operation,
                            const std::string& ue_id,
                            const std::string& outcome) {
  Logger::udr_app().info(
      "[AUDIT] op=%s ueid_hash=%s outcome=%s",
      operation, hash_ue_id(ue_id), outcome);
}

void lcs_audit::log_batch(const std::string& operation,
                            size_t count, size_t success, size_t failed) {
  Logger::udr_app().info(
      "[AUDIT] op=%s count=%zu success=%zu failed=%zu",
      operation, count, success, failed);
}

}  // namespace oai::udr::app
