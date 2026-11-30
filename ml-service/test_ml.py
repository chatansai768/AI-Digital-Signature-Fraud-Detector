import unittest

from model_engine import analyze_features


class IsolationForestTests(unittest.TestCase):
    def test_normal_session_is_low_risk(self):
        result = analyze_features(
            {
                "events_last_1h": 4,
                "signs_last_1h": 1,
                "tamper_count_24h": 0,
                "failure_ratio_24h": 0.05,
                "off_hours_ratio": 0.1,
                "unique_ips_24h": 1,
                "unique_user_agents_24h": 1,
                "min_inter_event_seconds": 300,
            }
        )

        self.assertFalse(result["is_anomaly"])
        self.assertEqual(result["risk_level"], "LOW")
        self.assertGreaterEqual(result["ml_anomaly_score"], 0)
        self.assertLessEqual(result["ml_anomaly_score"], 100)
        self.assertGreaterEqual(result["risk_score"], 0)
        self.assertLessEqual(result["risk_score"], 100)

    def test_high_tamper_burst_is_high_risk_anomaly(self):
        result = analyze_features(
            {
                "events_last_1h": 150,
                "signs_last_1h": 40,
                "tamper_count_24h": 8,
                "failure_ratio_24h": 0.9,
                "off_hours_ratio": 0.95,
                "unique_ips_24h": 20,
                "unique_user_agents_24h": 25,
                "min_inter_event_seconds": 0.1,
            }
        )

        self.assertTrue(result["is_anomaly"])
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertGreaterEqual(result["risk_score"], 70)
        self.assertLessEqual(result["ml_anomaly_score"], 100)
        self.assertLessEqual(result["risk_score"], 100)
        self.assertTrue(result["reasons"])


if __name__ == "__main__":
    unittest.main()
