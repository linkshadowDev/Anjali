import socket
import time
from sys import platform
from KlAkOAPI.Params import KlAkParams, KlAkArray
from KlAkOAPI.AdmServer import KlAkAdmServer
from KlAkOAPI.SrvView import KlAkSrvView


def GetServer(ipAddress,port,user,pwd):
    
    server_address = ipAddress
    server_port = port
    server_url = 'https://'+server_address+':'+ str(server_port)

    username = user
    password = pwd
   
    server = KlAkAdmServer.Create(server_url, username, password, verify = False)
    return server
    
def Enumerate(oSrvView, wstrIteratorId): 
    iRecordCount = oSrvView.GetRecordCount(wstrIteratorId).RetVal() 
    iStep = 200
    iStart = 0
    while iStart < iRecordCount:
        pRecords = oSrvView.GetRecordRange(wstrIteratorId, iStart, iStart + iStep).OutPar('pRecords')
        for oObj in pRecords['KLCSP_ITERATOR_ARRAY']:
            print('TrusteeId: ', oObj['ul_llTrusteeId'], ', DisplayName: ', oObj['ul_wstrDisplayName'])
        iStart += iStep + 1

    oSrvView.ReleaseIterator(wstrIteratorId)

    
def main():
    ''' This sample shows how you can use srvview '''
    print (main.__doc__)
    ipAddress = "172.16.88.36"
    port = "13299"
    username = "Administrator"
    password = "L!nkSh@d0w"
    server = GetServer(ipAddress,port,username,password)
    #connect to KSC server using basic auth by default
    

    oSrvView = KlAkSrvView(server)  
    oFields2Return = KlAkArray(['ul_llTrusteeId',  'ul_wstrDisplayName'])
    oField2Order = KlAkArray([{'Name': 'ul_llTrusteeId', 'Asc': True}])

    wstrIteratorId = oSrvView.ResetIterator('GlobalUsersListSrvViewName', '', oFields2Return, oField2Order, {}, lifetimeSec = 60 * 60 * 3).OutPar('wstrIteratorId')
    
    Enumerate(oSrvView, wstrIteratorId)

    
if __name__ == '__main__':
    main()