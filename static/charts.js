const d = JSON.parse(document.getElementById('chart-data').dataset.chart);
const GREEN = '#15803d', RED = '#b91c1c';

new Chart(document.getElementById('chartTotals'), {
  type: 'doughnut',
  data: {
    labels: ['Ingresos', 'Gastos'],
    datasets: [{ data: [d.ingresos, d.gastos], backgroundColor: [GREEN, RED] }]
  },
  options: { maintainAspectRatio: false, plugins: { legend: { position: 'bottom' } } }
});

new Chart(document.getElementById('chartMonthly'), {
  type: 'bar',
  data: {
    labels: d.meses,
    datasets: [
      { label: 'Ingresos', data: d.ingresos_mes, backgroundColor: GREEN },
      { label: 'Gastos',   data: d.gastos_mes,   backgroundColor: RED }
    ]
  },
  options: { maintainAspectRatio: false, scales: { y: { beginAtZero: true } } }
});