import axios from "axios";

export const api = axios.create({
  baseURL: "/api/v1",
  headers: {
    "X-API-Key": import.meta.env.VITE_API_KEY ?? "change-me",
  },
});
