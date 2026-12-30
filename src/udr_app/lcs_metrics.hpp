/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * Prometheus metrics for LCS privacy operations.
 */

#ifndef LCS_METRICS_HPP
#define LCS_METRICS_HPP

#include <chrono>
#include <memory>
#include <string>

#include <prometheus/counter.h>
#include <prometheus/exposer.h>
#include <prometheus/histogram.h>
#include <prometheus/registry.h>

namespace oai::udr::app {

class lcs_metrics {
 public:
  static lcs_metrics& instance();

  void start_exposer(uint16_t port = 9090);

  void inc_request(const std::string& method, const std::string& status);
  void inc_provisioning(const std::string& type, const std::string& status);
  void observe_duration(const std::string& method, double seconds);

  class scoped_timer {
   public:
    scoped_timer(const std::string& method)
        : m_method(method),
          m_start(std::chrono::steady_clock::now()) {}
    ~scoped_timer() {
      auto elapsed = std::chrono::steady_clock::now() - m_start;
      double secs =
          std::chrono::duration<double>(elapsed).count();
      lcs_metrics::instance().observe_duration(m_method, secs);
    }

   private:
    std::string m_method;
    std::chrono::steady_clock::time_point m_start;
  };

 private:
  lcs_metrics();

  std::shared_ptr<prometheus::Registry> m_registry;
  std::unique_ptr<prometheus::Exposer> m_exposer;

  prometheus::Family<prometheus::Counter>& m_request_total;
  prometheus::Family<prometheus::Counter>& m_provisioning_total;
  prometheus::Family<prometheus::Histogram>& m_duration_seconds;
};

}  // namespace oai::udr::app

#endif  // LCS_METRICS_HPP
