package main

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

type promMetrics struct {
	verifications *prometheus.CounterVec
	counterReject *prometheus.CounterVec
	reattest      *prometheus.CounterVec
}

func newPromMetrics(reg prometheus.Registerer) *promMetrics {
	m := &promMetrics{
		verifications: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "attestkit_verifications_total",
			Help: "Total AttestKit verification evaluations by provider, mode, tier, reason, route, and enforcement.",
		}, []string{"provider", "mode", "tier", "reason", "route", "enforced"}),
		counterReject: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "attestkit_counter_rejects_total",
			Help: "Total rejected out-of-window or replayed assertion counters.",
		}, []string{"provider"}),
		reattest: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "attestkit_reattest_total",
			Help: "Total REATTEST_REQUIRED responses emitted due to unknown device keys.",
		}, []string{"provider"}),
	}
	reg.MustRegister(m.verifications, m.counterReject, m.reattest)
	return m
}

func (m *promMetrics) RecordVerification(provider verdict.Provider, mode verdict.Mode, tier verdict.Tier, reasons []string, route string, enforced bool) {
	reason := "NONE"
	if len(reasons) > 0 {
		reason = reasons[0]
	}
	m.verifications.WithLabelValues(
		string(provider),
		string(mode),
		string(tier),
		reason,
		route,
		strconv.FormatBool(enforced),
	).Inc()
}

func (m *promMetrics) RecordCounterReject(provider verdict.Provider) {
	m.counterReject.WithLabelValues(string(provider)).Inc()
}

func (m *promMetrics) RecordReattestRequired(provider verdict.Provider) {
	m.reattest.WithLabelValues(string(provider)).Inc()
}
