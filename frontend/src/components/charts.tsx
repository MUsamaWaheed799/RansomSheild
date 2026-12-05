import {
  ArcElement, BarElement, CategoryScale, Chart as ChartJS, Filler, Legend, LineElement, LinearScale,
  PointElement, Tooltip,
} from 'chart.js'
import { Bar, Doughnut, Line } from 'react-chartjs-2'

ChartJS.register(ArcElement, BarElement, CategoryScale, Filler, Legend, LineElement, LinearScale, PointElement, Tooltip)
ChartJS.defaults.color = '#94a3b8'
ChartJS.defaults.borderColor = '#1f3558'

const grid = { color: '#1f3558' }

export const TimelineChart = ({ labels, values }: { labels: string[]; values: number[] }) => (
  <Line
    data={{ labels, datasets: [{ label: 'Events / minute', data: values, borderColor: '#2dd4bf', backgroundColor: 'rgba(45,212,191,0.15)', fill: true, tension: 0.3, pointRadius: 0 }] }}
    options={{ responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: { x: { grid, ticks: { maxTicksLimit: 6 } }, y: { grid, beginAtZero: true, ticks: { precision: 0 } } } }}
  />
)

export const DonutChart = ({ labels, values, colors }: { labels: string[]; values: number[]; colors: string[] }) => (
  <Doughnut
    data={{ labels, datasets: [{ data: values, backgroundColor: colors, borderColor: '#0f1f38', borderWidth: 2 }] }}
    options={{ responsive: true, maintainAspectRatio: false, cutout: '65%', plugins: { legend: { position: 'bottom' } } }}
  />
)

export const BarChart = ({ labels, values, color = '#38bdf8' }: { labels: string[]; values: number[]; color?: string }) => (
  <Bar
    data={{ labels, datasets: [{ data: values, backgroundColor: color, borderRadius: 4 }] }}
    options={{ responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: { x: { grid: { display: false } }, y: { grid, beginAtZero: true, ticks: { precision: 0 } } } }}
  />
)
