import { api } from './client';

export async function loadItems() {
  return api.get('/items');
}

export async function notify() {
  return api.post('/notify');
}

export async function health() {
  return fetch('/api/v1/health');
}
