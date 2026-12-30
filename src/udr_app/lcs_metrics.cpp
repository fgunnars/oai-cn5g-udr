/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "lcs_metrics.hpp"

#include "logger.hpp"

namespace oai::udr::app {

lcs_metrics::lcs_metrics()
    : m_registry(std::make_shared<prometheus::Registry>()),
      m_request_total(prometheus::BuildCounter()
                          .Name("oai_udr_lcs_privacy_requests_total")
                          .Help("Total LCS privacy requests")
                          .Register(*m_registry)),
      m_provisioning_total(prometheus::BuildCounter()
                               .Name("oai_udr_lcs_provisioning_requests_total")
                               .Help("Total LCS provisioning requests")
                               .Register(*m_registry)),
      m_duration_seconds(prometheus::BuildHistogram()
                             .Name("oai_udr_lcs_privacy_duration_seconds")
                             .Help("LCS privacy request duration in seconds")
                             .Register(*m_registry)) {}

lcs_metrics& lcs_metrics::instance() {
  static lcs_metrics inst;
  return inst;
}

void lcs_metrics::start_exposer(uint16_t port) {
  try {
    m_exposer =
        std::make_unique<prometheus::Exposer>("0.0.0.0:" + std::to_string(port));
    m_exposer->RegisterCollectable(m_registry);
    Logger::udr_app().info("Prometheus metrics exposer started on port %d", port);
  } catch (std::exception& e) {
    Logger::udr_app().error(
        "Failed to start Prometheus exposer on port %d: %s", port, e.what());
  }
}

void lcs_metrics::inc_request(const std::string& method,
                               const std::string& status) {
  m_request_total.Add({{"method", method}, {"status", status}}).Increment();
}

void lcs_metrics::inc_provisioning(const std::string& type,
                                    const std::string& status) {
  m_provisioning_total.Add({{"type", type}, {"status", status}}).Increment();
}

void lcs_metrics::observe_duration(const std::string& method, double seconds) {
  m_duration_seconds
      .Add({{"method", method}},
           prometheus::Histogram::BucketBoundaries{
               0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0})
      .Observe(seconds);
}

}  // namespace oai::udr::app
