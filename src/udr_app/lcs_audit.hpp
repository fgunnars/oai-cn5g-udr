/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * Audit logging for LCS privacy write operations.
 */

#ifndef LCS_AUDIT_HPP
#define LCS_AUDIT_HPP

#include <cstddef>
#include <string>

namespace oai::udr::app {

class lcs_audit {
 public:
  static void log_write(const std::string& operation,
                         const std::string& ue_id,
                         const std::string& outcome);

  static void log_batch(const std::string& operation,
                         size_t count, size_t success, size_t failed);
};

}  // namespace oai::udr::app

#endif  // LCS_AUDIT_HPP
