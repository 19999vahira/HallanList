import { Link } from 'react-router-dom';

export default function NotFoundPage() {
  return (
    <main style={{ fontFamily: 'Inter, sans-serif', padding: 40 }}>
      <h1>Page not found</h1>
      <p><Link to="/">Back to the Hallan portal</Link></p>
    </main>
  );
}
