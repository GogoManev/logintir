import {fireEvent, render, screen} from '@testing-library/react';
import {useAuth0} from '@auth0/auth0-react';
import {useApi} from './hooks/useApi';
import App from './App';

jest.mock('@auth0/auth0-react', () => ({useAuth0: jest.fn()}));
jest.mock('./hooks/useApi');

test('displays loading state', () => {
    useAuth0.mockReturnValue({isLoading: true});
    render(<App/>);
    expect(screen.getByText('Loading...')).toBeInTheDocument();
});

test('offers login and signup after authentication errors', () => {
    const loginWithRedirect = jest.fn();
    useAuth0.mockReturnValue({loginWithRedirect, error: new Error('Login failed')});
    render(<App/>);
    expect(screen.getByRole('alert')).toHaveTextContent('Login failed');
    fireEvent.click(screen.getByText('Login'));
    expect(loginWithRedirect).toHaveBeenCalledWith();
    fireEvent.click(screen.getByText('Signup'));
    expect(loginWithRedirect).toHaveBeenCalledWith({authorizationParams: {screen_hint: 'signup'}});
});

test('loads the local profile and signs out', async () => {
    const logout = jest.fn();
    useAuth0.mockReturnValue({isAuthenticated: true, user: {sub: 'abc'}, logout});
    useApi.mockReturnValue(jest.fn().mockResolvedValue({
        ok: true, json: async () => ({id: 'local-id', email: 'me@example.com'})
    }));
    render(<App/>);
    expect(await screen.findByText('Account ID local-id')).toBeInTheDocument();
    fireEvent.click(screen.getByText('Logout'));
    expect(logout).toHaveBeenCalledWith({logoutParams: {returnTo: window.location.origin}});
});

test('requests verification when the API denies access', async () => {
    useAuth0.mockReturnValue({isAuthenticated: true, user: {sub: 'abc', email_verified: false}});
    useApi.mockReturnValue(jest.fn().mockResolvedValue({status: 403, ok: false}));
    render(<App/>);
    expect(await screen.findByRole('alert')).toHaveTextContent('Verify your email');
});

test('cleans failed callback parameters and keeps the original error visible', () => {
    window.history.replaceState(null, '', '/?error=access_denied&state=old&error_description=denied&tab=logs#top');
    useAuth0.mockReturnValue({error: new Error('Access denied')});
    render(<App/>);
    expect(screen.getByRole('alert')).toHaveTextContent('Access denied');
    expect(window.location.search).toBe('?tab=logs');
    expect(window.location.hash).toBe('#top');
    window.history.replaceState(null, '', '/');
});
