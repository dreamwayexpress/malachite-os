/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        malachite: {
          400: "#34d399",
          500: "#10b981",
          600: "#059669",
          950: "#022c22",
        },
      },
    },
  },
  plugins: [],
};
