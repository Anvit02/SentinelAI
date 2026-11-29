import os
os.environ['DATABASE_URL'] = 'sqlite:///./sentinelai_test.db'
from fastapi.testclient import TestClient
from app.main import app

def test_end_to_end():
    with TestClient(app) as client:
        assert client.get('/api/health').status_code == 200
        assert len(client.get('/api/events').json()) >= 4
        critical = client.post('/api/investigations/evt-001')
        assert critical.status_code == 200
        assert critical.json()['risk_score'] == 94
        assert critical.json()['auto_actions_executed'] is False
        assert critical.json()['authentication_analysis'] is None
        assert critical.json()['anomaly_analysis'] is None
        assert critical.json()['threat_classification'] is None
        assert critical.json()['hybrid_risk']['mode'] == 'rules_only'
        new = client.post('/api/events', json={'user':'tester@example.test','type':'failed_login','ip':'192.0.2.10','country':'US'})
        assert new.status_code == 201
        event_id = new.json()['id']
        report = client.post('/api/investigations/' + event_id)
        assert report.status_code == 200
        analysis = report.json()['authentication_analysis']
        assert analysis['model_version'] == 'auth-retry-histogram-v1'
        assert analysis['flagged'] is False
        assert 0 <= analysis['suspicion_score'] < 0.5
        saved = client.get('/api/investigations/' + report.json()['id'])
        assert saved.json()['authentication_analysis'] == analysis
        anomaly = report.json()['anomaly_analysis']
        assert anomaly['model_version'] == 'auth-isolation-forest-v1'
        assert anomaly['features'] == {'failed_logins': 0, 'recent_failure_events': 1}
        assert 0 < anomaly['anomaly_score'] < 1
        assert saved.json()['anomaly_analysis'] == anomaly
        classification = report.json()['threat_classification']
        assert classification['model_version'] == 'auth-classifier-v1'
        assert classification['label'] == 'routine'
        assert 0 <= classification['score'] < classification['threshold']
        assert saved.json()['threat_classification'] == classification
        assert saved.json()['hybrid_risk'] == report.json()['hybrid_risk']
        assert report.json()['hybrid_risk']['decision'] == 'below_threshold'
        suspicious_event = client.get('/api/events/evt-002').json()
        suspicious = client.post('/api/investigations/' + suspicious_event['id']).json()
        assert suspicious['threat_classification']['label'] == 'suspicious'
        assert suspicious['risk_score'] == 55
        risk = suspicious['hybrid_risk']
        assert risk['decision'] == 'flagged'
        assert abs(sum(risk['component_points'].values()) - risk['score']) <= 0.02
        explanation = risk['classifier_explanation']
        reconstructed = explanation['baseline'] + sum(explanation['contributions'].values())
        assert abs(reconstructed - suspicious['threat_classification']['score']) < 0.0001
        outlier = client.post('/api/events', json={
            'user': 'outlier@example.test', 'type': 'failed_login',
            'ip': '192.0.2.11', 'country': 'US', 'failed_logins': 1000,
        }).json()
        abstained = client.post('/api/investigations/' + outlier['id']).json()['hybrid_risk']
        assert abstained['decision'] == 'review_required'
        assert abstained['out_of_distribution'] is True
        assert abstained['score'] is None
        assert abstained['classifier_explanation'] is None
        assert client.post('/api/investigations/' + event_id).json()['id'] == report.json()['id']
        assert client.patch('/api/investigations/' + critical.json()['id'], json={'status':'resolved'}).json()['status'] == 'resolved'
        assert client.get('/api/stats').json()['investigations'] >= 2
        assert client.post('/api/investigations/missing').status_code == 404
