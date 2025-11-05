// Enhanced Network IDS Dashboard JavaScript with IP Intelligence

let alertsChart = null;
let typesChart = null;
let geoChart = null;
let refreshInterval = null;

// Initialize dashboard
document.addEventListener('DOMContentLoaded', function() {
    // Initialize Feather icons
    feather.replace();
    
    // Initialize charts
    initializeCharts();
    
    // Load initial data
    refreshData();
    
    // Set up auto-refresh
    refreshInterval = setInterval(refreshData, 5000);
    
    // Update current time
    updateCurrentTime();
    setInterval(updateCurrentTime, 1000);
    
    // Set up event listeners
    setupEventListeners();
});

function setupEventListeners() {
    // Severity filter
    document.getElementById('severity-filter').addEventListener('change', function() {
        loadAlerts();
    });
    
    // IP search on Enter key
    document.getElementById('ip-search').addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            searchByIP();
        }
    });
}

function updateCurrentTime() {
    const now = new Date();
    document.getElementById('current-time').textContent = now.toLocaleTimeString();
}

function refreshData() {
    loadSystemStatus();
    loadStatistics();
    loadAlerts();
    loadTopSources();
    updateCharts();
    loadThreatIntelSummary();
}

function loadSystemStatus() {
    fetch('/api/status')
        .then(response => response.json())
        .then(data => {
            const statusBadge = document.getElementById('status-badge');
            if (data.status === 'running') {
                statusBadge.textContent = 'Running';
                statusBadge.className = 'badge bg-success me-2';
            } else {
                statusBadge.textContent = 'Stopped';
                statusBadge.className = 'badge bg-danger me-2';
            }
        })
        .catch(error => {
            console.error('Error loading system status:', error);
            const statusBadge = document.getElementById('status-badge');
            statusBadge.textContent = 'Error';
            statusBadge.className = 'badge bg-warning me-2';
        });
}

function loadStatistics() {
    fetch('/api/traffic/stats')
        .then(response => response.json())
        .then(data => {
            document.getElementById('packets-captured').textContent = formatNumber(data.packets_captured || 0);
            document.getElementById('packets-per-second').textContent = (data.packets_per_second || 0).toFixed(1);
            document.getElementById('uptime').textContent = formatUptime(data.uptime || 0);
        })
        .catch(error => console.error('Error loading traffic stats:', error));
    
    fetch('/api/alerts/statistics')
        .then(response => response.json())
        .then(data => {
            document.getElementById('total-alerts').textContent = formatNumber(data.total_alerts || 0);
            document.getElementById('alerts-last-hour').textContent = formatNumber(data.alerts_last_hour || 0);
            document.getElementById('critical-alerts').textContent = formatNumber(data.by_severity?.critical || 0);
            
            // Update threat statistics if available
            if (data.threat_enhanced_alerts !== undefined) {
                updateThreatStats(data);
            }
        })
        .catch(error => console.error('Error loading alert statistics:', error));
}

function updateThreatStats(data) {
    // Add threat-enhanced alerts indicator
    const threatCount = data.threat_enhanced_alerts || 0;
    const totalAlerts = data.total_alerts || 1;
    const threatPercentage = ((threatCount / totalAlerts) * 100).toFixed(1);
    
    // Find or create threat indicator
    let threatIndicator = document.getElementById('threat-indicator');
    if (!threatIndicator) {
        threatIndicator = document.createElement('div');
        threatIndicator.id = 'threat-indicator';
        threatIndicator.className = 'mt-2 text-center';
        document.querySelector('.stat-card:last-child .card-body').appendChild(threatIndicator);
    }
    
    threatIndicator.innerHTML = `
        <small class="text-muted">
            <i data-feather="shield" class="me-1"></i>
            ${threatCount} threat-enhanced (${threatPercentage}%)
        </small>
    `;
    feather.replace();
}

function loadThreatIntelSummary() {
    // Load threat intelligence summary data
    fetch('/api/threat_intel/summary')
        .then(response => response.json())
        .then(data => {
            updateThreatIntelDisplay(data);
        })
        .catch(error => console.error('Error loading threat intel summary:', error));
}

function updateThreatIntelDisplay(data) {
    // Update threat intelligence indicators if they exist in the UI
    if (data && data.high_risk_ips) {
        // This would update threat intelligence displays
        console.log('Threat intelligence updated:', data);
    }
}

function loadAlerts() {
    const severity = document.getElementById('severity-filter').value;
    let url = '/api/alerts?limit=50';
    if (severity) {
        url += `&severity=${severity}`;
    }
    
    fetch(url)
        .then(response => response.json())
        .then(data => {
            displayAlerts(data.alerts || []);
        })
        .catch(error => console.error('Error loading alerts:', error));
}

function displayAlerts(alerts) {
    const tbody = document.getElementById('alerts-table');
    tbody.innerHTML = '';
    
    if (alerts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="text-center text-muted">No alerts found</td></tr>';
        return;
    }
    
    alerts.forEach(alert => {
        const row = document.createElement('tr');
        row.className = 'alert-row';
        row.onclick = () => showAlertDetails(alert);
        
        const severityClass = `severity-${alert.severity}`;
        const alertTypeClass = alert.type === 'signature' ? 'alert-signature' : 'alert-anomaly';
        
        // Enhanced display with IP intelligence
        const srcIpInfo = alert.src_ip_info || {};
        const locationInfo = getLocationString(srcIpInfo);
        const threatIndicator = getThreatIndicator(srcIpInfo);
        
        row.innerHTML = `
            <td class="timestamp">${formatTimestamp(alert.timestamp)}</td>
            <td><span class="${alertTypeClass}">${alert.type}</span></td>
            <td>
                <div class="ip-address">${alert.src_ip}</div>
                ${locationInfo ? `<small class="text-muted">${locationInfo}</small>` : ''}
                ${threatIndicator}
            </td>
            <td class="ip-address">${alert.dst_ip}${alert.dst_port ? ':' + alert.dst_port : ''}</td>
            <td><span class="badge ${severityClass}">${alert.severity}</span></td>
            <td>${truncateText(alert.attack_name || alert.message || 'Unknown', 50)}</td>
            <td>
                <button class="btn btn-sm btn-outline-primary" onclick="showIPThreatReport('${alert.src_ip}', event)">
                    <i data-feather="info" style="width: 14px; height: 14px;"></i>
                </button>
            </td>
        `;
        
        tbody.appendChild(row);
    });
    
    feather.replace();
}

function getLocationString(ipInfo) {
    if (!ipInfo) return '';
    
    const parts = [];
    if (ipInfo.city) parts.push(ipInfo.city);
    if (ipInfo.country) parts.push(ipInfo.country);
    
    return parts.join(', ');
}

function getThreatIndicator(ipInfo) {
    if (!ipInfo) return '';
    
    const threatScore = ipInfo.threat_score || 0;
    if (threatScore > 7) {
        return '<span class="badge bg-danger badge-sm">High Threat</span>';
    } else if (threatScore > 4) {
        return '<span class="badge bg-warning badge-sm">Medium Threat</span>';
    } else if (threatScore > 0) {
        return '<span class="badge bg-info badge-sm">Low Threat</span>';
    }
    
    return '';
}

function loadTopSources() {
    fetch('/api/top_sources')
        .then(response => response.json())
        .then(data => {
            displayTopSources(data.top_sources || []);
            displayTopCountries(data.top_countries || []);
        })
        .catch(error => console.error('Error loading top sources:', error));
}

function displayTopSources(sources) {
    const container = document.getElementById('top-sources');
    container.innerHTML = '';
    
    if (sources.length === 0) {
        container.innerHTML = '<p class="text-muted">No alert sources found</p>';
        return;
    }
    
    sources.slice(0, 10).forEach(source => {
        const item = document.createElement('div');
        item.className = 'source-item';
        
        // Handle both array format [ip, count] and object format
        const ip = source.ip || source[0];
        const count = source.alert_count || source[1];
        const threatBadge = source.threat_score > 5 ? 
            `<span class="badge bg-danger badge-sm ms-2">Threat</span>` : '';
            
        item.innerHTML = `
            <div>
                <span class="source-ip cursor-pointer" onclick="searchByIP('${ip}')">${ip}</span>
                ${threatBadge}
                ${source.country && source.country !== 'Unknown' ? 
                    `<div class="small text-muted">
                        ${source.country}
                        ${source.isp && source.isp !== 'Unknown' ? ' • ' + truncateText(source.isp, 20) : ''}
                    </div>` : ''}
            </div>
            <div class="text-end">
                <span class="alert-count">${count}</span>
                <div>
                    <button class="btn btn-sm btn-outline-secondary mt-1" onclick="showIPThreatReport('${ip}', event)">
                        <i data-feather="info" style="width: 12px; height: 12px;"></i>
                    </button>
                </div>
            </div>
        `;
        container.appendChild(item);
    });
    
    feather.replace();
}

function displayTopCountries(countries) {
    // Add a new section for top countries if not exists
    let countrySection = document.getElementById('top-countries-section');
    if (!countrySection && countries && countries.length > 0) {
        const topSourcesCard = document.querySelector('#top-sources').closest('.card');
        const countryCard = document.createElement('div');
        countryCard.className = 'card mt-3';
        countryCard.innerHTML = `
            <div class="card-header">
                <h6 class="card-title mb-0">
                    <i data-feather="globe" class="me-2"></i>Top Countries
                </h6>
            </div>
            <div class="card-body">
                <div id="top-countries"></div>
            </div>
        `;
        topSourcesCard.parentNode.appendChild(countryCard);
        feather.replace();
    }
    
    const container = document.getElementById('top-countries');
    if (!container) return;
    
    container.innerHTML = '';
    countries.slice(0, 5).forEach(country => {
        const item = document.createElement('div');
        item.className = 'source-item';
        item.innerHTML = `
            <span class="country-name">${country.country || country[0]}</span>
            <span class="alert-count">${country.count || country[1]}</span>
        `;
        container.appendChild(item);
    });
}

function showIPThreatReport(ip, event) {
    if (event) {
        event.stopPropagation();
    }
    
    // Show loading state
    const modal = new bootstrap.Modal(document.getElementById('threatModal') || createThreatModal());
    const modalBody = document.querySelector('#threatModal .modal-body');
    modalBody.innerHTML = '<div class="text-center"><div class="spinner-border" role="status"></div><p>Loading threat report...</p></div>';
    modal.show();
    
    // Fetch threat intelligence report
    fetch(`/api/threat_intel/ip/${ip}`)
        .then(response => response.json())
        .then(data => {
            displayThreatReport(data);
        })
        .catch(error => {
            modalBody.innerHTML = `<div class="alert alert-danger">Error loading threat report: ${error.message}</div>`;
        });
}

function createThreatModal() {
    const modalHtml = `
        <div class="modal fade" id="threatModal" tabindex="-1">
            <div class="modal-dialog modal-lg">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">IP Threat Report</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body"></div>
                </div>
            </div>
        </div>
    `;
    document.body.insertAdjacentHTML('beforeend', modalHtml);
    return document.getElementById('threatModal');
}

function displayThreatReport(data) {
    const modalBody = document.querySelector('#threatModal .modal-body');
    const ip = data.ip;
    const info = data.info || {};
    
    modalBody.innerHTML = `
        <div class="row">
            <div class="col-md-6">
                <h6>Basic Information</h6>
                <table class="table table-sm">
                    <tr><td>IP Address:</td><td class="text-monospace">${ip}</td></tr>
                    <tr><td>Country:</td><td>${info.country || 'Unknown'}</td></tr>
                    <tr><td>Region:</td><td>${info.region || 'Unknown'}</td></tr>
                    <tr><td>City:</td><td>${info.city || 'Unknown'}</td></tr>
                    <tr><td>ISP:</td><td>${info.isp || 'Unknown'}</td></tr>
                    <tr><td>Organization:</td><td>${info.org || 'Unknown'}</td></tr>
                </table>
            </div>
            <div class="col-md-6">
                <h6>Threat Assessment</h6>
                <table class="table table-sm">
                    <tr><td>Threat Score:</td><td><span class="badge ${getThreatScoreBadgeClass(info.threat_score)}">${info.threat_score || 0}/10</span></td></tr>
                    <tr><td>Is Malicious:</td><td>${info.is_malicious ? '<span class="text-danger">Yes</span>' : '<span class="text-success">No</span>'}</td></tr>
                    <tr><td>Is Tor:</td><td>${info.is_tor ? '<span class="text-warning">Yes</span>' : 'No'}</td></tr>
                    <tr><td>Is VPN:</td><td>${info.is_vpn ? '<span class="text-info">Yes</span>' : 'No'}</td></tr>
                </table>
            </div>
        </div>
        ${data.alerts_count ? `
        <div class="row mt-3">
            <div class="col-12">
                <h6>Alert History</h6>
                <p>This IP has generated <strong>${data.alerts_count}</strong> alerts in our system.</p>
            </div>
        </div>` : ''}
    `;
}

function getThreatScoreBadgeClass(score) {
    if (score > 7) return 'bg-danger';
    if (score > 4) return 'bg-warning';
    if (score > 0) return 'bg-info';
    return 'bg-secondary';
}

function initializeCharts() {
    // Alert Trends Chart
    const alertTrendsCtx = document.getElementById('alertTrendsChart').getContext('2d');
    alertsChart = new Chart(alertTrendsCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Alerts',
                data: [],
                borderColor: 'rgb(220, 53, 69)',
                backgroundColor: 'rgba(220, 53, 69, 0.1)',
                tension: 0.4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: {
                    beginAtZero: true
                }
            },
            plugins: {
                legend: {
                    display: false
                }
            }
        }
    });
    
    // Alert Types Chart
    const alertTypesCtx = document.getElementById('alertTypesChart').getContext('2d');
    typesChart = new Chart(alertTypesCtx, {
        type: 'doughnut',
        data: {
            labels: ['Signature', 'Anomaly'],
            datasets: [{
                data: [0, 0],
                backgroundColor: [
                    'rgb(220, 53, 69)',
                    'rgb(253, 126, 20)'
                ]
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom'
                }
            }
        }
    });
    
    // Geographic Chart (if element exists)
    const geoCtx = document.getElementById('geoChart');
    if (geoCtx) {
        geoChart = new Chart(geoCtx.getContext('2d'), {
            type: 'bar',
            data: {
                labels: [],
                datasets: [{
                    label: 'Alerts by Country',
                    data: [],
                    backgroundColor: 'rgba(54, 162, 235, 0.6)',
                    borderColor: 'rgb(54, 162, 235)',
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: {
                        beginAtZero: true
                    }
                }
            }
        });
    }
}

function updateCharts() {
    fetch('/api/alerts/statistics')
        .then(response => response.json())
        .then(data => {
            // Update alert types chart
            const signatureCount = data.by_type?.signature || 0;
            const anomalyCount = data.by_type?.anomaly || 0;
            
            typesChart.data.datasets[0].data = [signatureCount, anomalyCount];
            typesChart.update();
            
            // Update trends chart (simplified - showing last 24 hours)
            updateTrendsChart();
            
            // Update geographic chart if available
            if (geoChart && data.by_country) {
                updateGeoChart(data.by_country);
            }
        })
        .catch(error => console.error('Error updating charts:', error));
}

function updateTrendsChart() {
    // Generate mock trend data for the last 24 hours
    const now = new Date();
    const labels = [];
    const data = [];
    
    for (let i = 23; i >= 0; i--) {
        const time = new Date(now.getTime() - i * 60 * 60 * 1000);
        labels.push(time.getHours() + ':00');
        data.push(Math.floor(Math.random() * 20)); // Mock data
    }
    
    alertsChart.data.labels = labels;
    alertsChart.data.datasets[0].data = data;
    alertsChart.update();
}

function updateGeoChart(countryData) {
    if (!geoChart) return;
    
    const countries = Object.keys(countryData).slice(0, 10);
    const counts = countries.map(country => countryData[country]);
    
    geoChart.data.labels = countries;
    geoChart.data.datasets[0].data = counts;
    geoChart.update();
}

function showAlertDetails(alert) {
    const modal = new bootstrap.Modal(document.getElementById('alertModal'));
    const detailsContainer = document.getElementById('alert-details');
    
    function ipInfoHtml(ip, info) {
        if (!info || Object.keys(info).length === 0) return '';
        return `
            <div class="mb-2">
                <strong>${ip}</strong><br>
                ${info.city ? info.city + ', ' : ''}${info.region ? info.region + ', ' : ''}${info.country ? info.country : ''}
                ${info.isp ? '<br><strong>ISP:</strong> ' + info.isp : ''}
                ${info.org ? '<br><strong>Org:</strong> ' + info.org : ''}
                ${info.hostname ? '<br><strong>Hostname:</strong> ' + info.hostname : ''}
                ${info.threat_score ? '<br><strong>Threat Score:</strong> ' + info.threat_score + '/10' : ''}
            </div>
        `;
    }

    let detailsHtml = `
        <div class="row">
            <div class="col-md-6">
                <h6>Basic Information</h6>
                <table class="table table-sm">
                    <tr><td>Alert ID:</td><td class="text-monospace">${alert.id}</td></tr>
                    <tr><td>Type:</td><td>${alert.type}</td></tr>
                    <tr><td>Timestamp:</td><td>${new Date(alert.timestamp * 1000).toLocaleString()}</td></tr>
                    <tr><td>Severity:</td><td><span class="badge severity-${alert.severity}">${alert.severity}</span></td></tr>
                </table>
            </div>
            <div class="col-md-6">
                <h6>Network Information</h6>
                <table class="table table-sm">
                    <tr><td>Source IP:</td><td class="text-monospace">${alert.src_ip}</td></tr>
                    <tr><td>Destination IP:</td><td class="text-monospace">${alert.dst_ip}</td></tr>
                    <tr><td>Source Port:</td><td>${alert.src_port || 'N/A'}</td></tr>
                    <tr><td>Destination Port:</td><td>${alert.dst_port || 'N/A'}</td></tr>
                    <tr><td>Protocol:</td><td>${alert.protocol || 'N/A'}</td></tr>
                </table>
            </div>
        </div>
    `;
    
    // Add IP intelligence information if available
    if (alert.src_ip_info || alert.dst_ip_info) {
        detailsHtml += `
            <div class="row mt-3">
                <div class="col-md-6">
                    <h6>Source IP Intelligence</h6>
                    ${ipInfoHtml(alert.src_ip, alert.src_ip_info)}
                </div>
                <div class="col-md-6">
                    <h6>Destination IP Intelligence</h6>
                    ${ipInfoHtml(alert.dst_ip, alert.dst_ip_info)}
                </div>
            </div>
        `;
    }
    
    if (alert.type === 'signature') {
        detailsHtml += `
            <div class="row mt-3">
                <div class="col-12">
                    <h6>Signature Details</h6>
                    <table class="table table-sm">
                        <tr><td>Signature ID:</td><td class="text-monospace">${alert.signature_id || 'N/A'}</td></tr>
                        <tr><td>Attack Name:</td><td>${alert.attack_name || 'N/A'}</td></tr>
                        <tr><td>Description:</td><td>${alert.description || 'N/A'}</td></tr>
                    </table>
                </div>
            </div>
        `;
    } else if (alert.type === 'anomaly') {
        detailsHtml += `
            <div class="row mt-3">
                <div class="col-12">
                    <h6>Anomaly Details</h6>
                    <table class="table table-sm">
                        <tr><td>Alert Type:</td><td>${alert.alert_type || 'N/A'}</td></tr>
                        <tr><td>Message:</td><td>${alert.message || 'N/A'}</td></tr>
                    </table>
                </div>
            </div>
        `;
        
        if (alert.details) {
            detailsHtml += `
                <div class="row mt-3">
                    <div class="col-12">
                        <h6>Additional Details</h6>
                        <pre class="bg-light p-2 rounded">${JSON.stringify(alert.details, null, 2)}</pre>
                    </div>
                </div>
            `;
        }
    }
    
    detailsContainer.innerHTML = detailsHtml;
    modal.show();
}

function exportAlerts() {
    fetch('/api/alerts/export')
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                showNotification('Alerts exported successfully to ' + data.filename, 'success');
            } else {
                showNotification('Export failed: ' + (data.error || 'Unknown error'), 'danger');
            }
        })
        .catch(error => {
            showNotification('Export failed: ' + error.message, 'danger');
        });
}

function searchByIP(ip) {
    const searchInput = document.getElementById('ip-search');
    if (ip) {
        searchInput.value = ip;
    }
    
    const ipAddress = searchInput.value.trim();
    if (!ipAddress) {
        showNotification('Please enter an IP address', 'warning');
        return;
    }
    
    fetch(`/api/alerts/search?ip=${encodeURIComponent(ipAddress)}`)
        .then(response => response.json())
        .then(data => {
            if (data.alerts && data.alerts.length > 0) {
                displayAlerts(data.alerts);
                showNotification(`Found ${data.count} alerts for IP ${ipAddress}`, 'success');
            } else {
                showNotification(`No alerts found for IP ${ipAddress}`, 'info');
                displayAlerts([]);
            }
        })
        .catch(error => {
            showNotification('Search failed: ' + error.message, 'danger');
        });
}

function showNotification(message, type) {
    // Create notification element
    const notification = document.createElement('div');
    notification.className = `alert alert-${type} alert-dismissible fade show position-fixed`;
    notification.style.cssText = 'top: 20px; right: 20px; z-index: 9999; max-width: 400px;';
    notification.innerHTML = `
        ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;
    
    document.body.appendChild(notification);
    
    // Auto-remove after 5 seconds
    setTimeout(() => {
        if (notification.parentNode) {
            notification.parentNode.removeChild(notification);
        }
    }, 5000);
}

// Utility functions
function formatNumber(num) {
    return num.toLocaleString();
}

function formatUptime(seconds) {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    
    if (days > 0) {
        return `${days}d ${hours}h`;
    } else if (hours > 0) {
        return `${hours}h ${minutes}m`;
    } else {
        return `${minutes}m`;
    }
}

function formatTimestamp(timestamp) {
    const date = new Date(timestamp * 1000);
    return date.toLocaleString();
}

function truncateText(text, maxLength) {
    if (text.length <= maxLength) return text;
    return text.substring(0, maxLength) + '...';
}

// Cleanup on page unload
window.addEventListener('beforeunload', function() {
    if (refreshInterval) {
        clearInterval(refreshInterval);
    }
});