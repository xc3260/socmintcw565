document.addEventListener("DOMContentLoaded", function () {
    const ctx = document.getElementById("trendChart");
    if (ctx) {
        // Set Chart.js defaults for premium dark mode aesthetics
        Chart.defaults.color = '#94a3b8';
        Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.08)';

        new Chart(ctx, {
            type: "line",
            data: {
                labels: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
                datasets: [{
                    label: "Alerts",
                    data: [12, 15, 18, 11, 25, 20, 27],
                    borderColor: "#00c8ff",
                    backgroundColor: "rgba(0, 200, 255, 0.1)",
                    fill: true,
                    tension: 0.4,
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
});
