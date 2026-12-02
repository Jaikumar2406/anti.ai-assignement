export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Poppins", "Inter", "system-ui", "sans-serif"],
        display: ['"Inter Display"', "Inter", "Poppins", "sans-serif"],
      },
      colors: {
        slate: {
          50: "#faf8ff",
          100: "#f0edfa",
          200: "#ddd8ec",
          300: "#c3bdd8",
          400: "#9a93b5",
          500: "#6b6389",
          600: "#3f3860",
          700: "#2b2542",
          800: "#191529",
          900: "#0b0914",
          950: "#050408",
        },
      },
      keyframes: {
        riseIn: {
          from: { opacity: "0", transform: "translateY(14px)" },
          to: { opacity: "1", transform: "translateY(0)" },
        },
      },
      animation: {
        riseIn: "riseIn 0.7s cubic-bezier(0.16, 1, 0.3, 1) both",
      },
    },
  },
  plugins: [],
};
