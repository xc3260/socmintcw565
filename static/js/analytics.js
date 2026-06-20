document.addEventListener("DOMContentLoaded", function () {
    // Apply visual defaults tailored for Dark Mode UI
    Chart.defaults.color = '#94a3b8';
    Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.08)';

    // Line Chart: Alert Trends
    const alertsCtx = document.getElementById("alertsChart");
    if (alertsCtx) {
        new Chart(alertsCtx, {
            type: "line",
            data: {
                labels: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
                datasets: [{
                    label: "Alerts Detected",
                    data: [12, 18, 22, 16, 30, 24, 35],
                    borderColor: "#00c8ff",
                    backgroundColor: "rgba(0, 200, 255, 0.1)",
                    fill: true,
                    tension: 0.3,
                    borderWidth: 2,
                    pointBackgroundColor: "#00c8ff",
                    pointBorderColor: "#ffffff",
                    pointHoverRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'top',
                    }
                },
                scales: {
                    x: {
                        grid: {
                            display: false
                        }
                    },
                    y: {
                        beginAtZero: true
                    }
                }
            }
        });
    }

    // Pie Chart: Alert Severity Distribution
    const pieCtx = document.getElementById("pieChart");
    if (pieCtx) {
        const labels = window.severityData ? Object.keys(window.severityData) : ["Low", "Medium", "High", "Critical"];
        const data = window.severityData ? Object.values(window.severityData) : [35, 25, 20, 20];
        
        new Chart(pieCtx, {
            type: "pie",
            data: {
                labels: labels,
                datasets: [{
                    data: data,
                    backgroundColor: ["#22c55e", "#facc15", "#f97316", "#ef4444"], // Green, Yellow, Orange, Red
                    borderWidth: 2,
                    borderColor: "#16213e" // Matches the card background for clean separation
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: {
                            padding: 15,
                            boxWidth: 12
                        }
                    }
                }
            }
        });
    }

    // Bar Chart: Investigation Volume
    const barCtx = document.getElementById("barChart");
    if (barCtx) {
        const labels = window.invTypesData ? Object.keys(window.invTypesData) : ["Username", "Email", "Domain", "Social Media"];
        const data = window.invTypesData ? Object.values(window.invTypesData) : [45, 30, 20, 15];

        new Chart(barCtx, {
            type: "bar",
            data: {
                labels: labels,
                datasets: [{
                    label: "Investigations Volume",
                    data: data,
                    backgroundColor: "rgba(59, 130, 246, 0.85)",
                    hoverBackgroundColor: "#3b82f6",
                    borderRadius: 6,
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false
                    }
                },
                scales: {
                    x: {
                        grid: {
                            display: false
                        }
                    },
                    y: {
                        beginAtZero: true,
                        ticks: {
                            precision: 0
                        }
                    }
                }
            }
        });
    }

    // Doughnut Chart: Telegram Threat Category Breakdown
    const telegramCtx = document.getElementById("telegramChart");
    if (telegramCtx) {
        const labels = window.telegramCategoriesData ? Object.keys(window.telegramCategoriesData) : ["Investment Scam", "Phishing", "Financial Fraud", "Impersonation", "Clean"];
        const data = window.telegramCategoriesData ? Object.values(window.telegramCategoriesData) : [0, 0, 0, 0, 0];

        new Chart(telegramCtx, {
            type: "doughnut",
            data: {
                labels: labels,
                datasets: [{
                    data: data,
                    backgroundColor: ["#ef4444", "#3b82f6", "#facc15", "#8b5cf6", "#10b981"], // Red, Blue, Yellow, Purple, Green
                    borderWidth: 2,
                    borderColor: "#16213e"
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: {
                            padding: 15,
                            boxWidth: 12
                        }
                    }
                }
            }
        });
    }

    // Horizontal Bar Chart: Case Status Breakdown
    const casesCtx = document.getElementById("casesChart");
    if (casesCtx) {
        const labels = window.caseStatusesData ? Object.keys(window.caseStatusesData) : ["Open", "Assigned", "Investigating", "Awaiting Review", "Closed"];
        const data = window.caseStatusesData ? Object.values(window.caseStatusesData) : [0, 0, 0, 0, 0];

        new Chart(casesCtx, {
            type: "bar",
            data: {
                labels: labels,
                datasets: [{
                    label: "Cases Status Count",
                    data: data,
                    backgroundColor: "rgba(139, 92, 246, 0.85)", // Purple matches cases theme
                    hoverBackgroundColor: "#8b5cf6",
                    borderRadius: 6,
                    borderWidth: 0
                }]
            },
            options: {
                indexAxis: 'y', // Makes it a horizontal bar chart
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false
                    }
                },
                scales: {
                    x: {
                        beginAtZero: true,
                        ticks: {
                            precision: 0
                        }
                    },
                    y: {
                        grid: {
                            display: false
                        }
                    }
                }
            }
        });
    }
});
