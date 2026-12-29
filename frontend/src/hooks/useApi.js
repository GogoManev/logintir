import {useAuth0} from '@auth0/auth0-react';
import {useCallback} from 'react';

export function useApi(){
    const {getAccessTokenSilently} = useAuth0();

    return useCallback(async (path, options = {}) => {
        const base = new URL(process.env.REACT_APP_API_URL);
        const url = new URL(path, base);
        if (url.origin !== base.origin || !url.pathname.startsWith('/api/')){
            throw new Error('Invalid API URL');
        }

        const headers = new Headers(options.headers);
        headers.set('Authorization', 'Bearer ' + await getAccessTokenSilently());
        return fetch(url.href, {...options, headers, credentials: 'omit', redirect: 'error'});
    }, [getAccessTokenSilently]);
}
