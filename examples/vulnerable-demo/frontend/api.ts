import axios from 'axios';

const client = axios.create({ baseURL: '/api' });

export function searchNotes() {
  return client.get('/notes/search');
}

export function exportNotes() {
  return client.post('/admin/export');
}
