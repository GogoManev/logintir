import {useEffect, useState} from 'react';
import {useAuth0} from '@auth0/auth0-react';
import {useApi} from './hooks/useApi';
import './App.css';

function Profile({user, login}){
    const api = useApi();
    const [account, setAccount] = useState(null);
    const [failure, setFailure] = useState(null);

    useEffect(() => {
        const controller = new AbortController();

        async function loadAccount(){
            try{
                const response = await api('/api/auth/me', {signal: controller.signal});
                if (!response.ok){
                    setFailure(response.status);
                    return;
                }
                setAccount(await response.json());
            }catch (error){
                if (!controller.signal.aborted){
                    setFailure('request');
                }
            }
        }

        loadAccount();
        return () => controller.abort();
    }, [api]);

    if (failure){
        return (
            <>
                <p role="alert">
                    {failure === 403 && !user.email_verified
                        ? 'Verify your email, then sign in again.'
                        : 'Unable to load your Logintir account. Please sign in again.'}
                </p>
                <button onClick={() => login({authorizationParams: {prompt: 'login'}})}>
                    Sign in again
                </button>
            </>
        );
    }

    if (!account){
        return <p>Loading account...</p>;
    }

    return (
        <section>
            <h2>User Profile</h2>
            <p>{user.name}</p>
            <p>Logged in as {account.email}</p>
            <p>Account ID {account.id}</p>
        </section>
    );
}

function App(){
    const {isLoading, isAuthenticated, error, loginWithRedirect, logout, user} = useAuth0();

    useEffect(() => {
        if (!error || isLoading){
            return;
        }

        const url = new URL(window.location.href);
        const params = url.searchParams;
        if (params.has('state') && (params.has('code') || params.has('error'))){
            for (const key of ['state', 'code', 'error', 'error_description', 'error_uri', 'iss']){
                params.delete(key);
            }
            window.history.replaceState(window.history.state, '', url.href);
        }
    }, [error, isLoading]);

    function signup(){
        return loginWithRedirect({authorizationParams: {screen_hint: 'signup'}});
    }

    function signOut(){
        return logout({logoutParams: {returnTo: window.location.origin}});
    }

    if (isLoading){
        return <p>Loading...</p>;
    }

    return (
        <div className="App">
            <h1>Palantir ahh log analyzer</h1>
            {error && <p role="alert">{error.message}</p>}
            {isAuthenticated && user ? (
                <>
                    <Profile key={user.sub} user={user} login={loginWithRedirect}/>
                    <button onClick={signOut}>Logout</button>
                </>
            ) : (
                <>
                    <button onClick={() => loginWithRedirect()}>Login</button>
                    <button onClick={signup}>Signup</button>
                </>
            )}
        </div>
    );
}

export default App;
