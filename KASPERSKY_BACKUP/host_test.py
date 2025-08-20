import os
import json
import sys
import pytz
import sqlite3
import time
from datetime import datetime, timedelta,date , tzinfo
import dateutil
from dateutil.parser import parse
import requests
import ipaddress
from base64 import b64encode
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from KlAkOAPI.AdmServer import KlAkAdmServer
from KlAkOAPI.HostGroup import KlAkHostGroup
from KlAkOAPI.ChunkAccessor import KlAkChunkAccessor
from KlAkOAPI.Params import KlAkParams, KlAkArray, paramParams, paramLong
from KlAkOAPI.EventProcessing import KlAkEventProcessing
from KlAkOAPI.EventProcessingFactory import KlAkEventProcessingFactory
from KlAkOAPI.Error import KlAkError, KlAkResponseError
from KlAkOAPI.HostTasks import KlAkHostTasks
from KlAkOAPI.CgwHelper import KlAkCgwHelper
from KlAkOAPI.GatewayConnection import KlAkGatewayConnection    
from KlAkOAPI.NagHstCtl import KlAkNagHstCtl
from KlAkOAPI.Tasks import KlAkTasks

def GetServer(ipAddress,port,user,pwd):
    
    server_address = ipAddress
    server_port = port
    server_url = 'https://'+server_address+':'+ str(server_port)

    username = user
    password = pwd
   
    server = KlAkAdmServer.Create(server_url, username, password, verify = False)
    return server
#-------------------
#----------------------------#
#     Find group
#----------------------------#
def find_groups(server):
    group_dict ={}
    strAccessor =KlAkHostGroup(server).FindGroups("", ['id', 'name'],[],{'KLGRP_FIND_FROM_CUR_VS_ONLY': True}, lMaxLifeTime = 100).OutPar('strAccessor')
    # print(strAccessor)
    nStart = 0
    nStep = 100
    oChunkAccessor = KlAkChunkAccessor (server)    
    nCount = oChunkAccessor.GetItemsCount(strAccessor).RetVal()
    # print("Found groups for query string:", nCount)
    oResult = KlAkArray([])
    # while nStart < nCount:
    oChunk = oChunkAccessor.GetItemsChunk(strAccessor, nStart, nStep)
    oGroups = oChunk.OutPar('pChunk')['KLCSP_ITERATOR_ARRAY']
    
    while nStart < nCount:
        for oObj in oGroups:
            group_dict[oObj["name"]] = oObj["id"]
           
            # if oObj["name"] == 'KATA':
            #     oResult.Add(str(oObj.GetValue("id")))
            # if oObj["name"] == 'Managed Devices':
            #     oResult.Add(str(oObj.GetValue("id")))
        nStart += nStep
    
    # return oResult
    return group_dict
    
#----------------------------#
#     Asset Collection
#----------------------------#
def FindHostsByQueryString(server, strQueryString):

    # print("Query string: " + strQueryString)

    strAccessor =KlAkHostGroup(server).FindHosts(strQueryString, ["KLHST_PRCST_PRODUCT_NAME","KLHST_PRCST_PRODUCT_VERSION","KLHST_WKS_DN","KLHST_WKS_GROUPID","KLHST_WKS_CREATED","KLHST_WKS_LAST_VISIBLE","KLHST_WKS_KEEP_CONNECTION","KLHST_WKS_LAST_INFOUDATE","KLHST_WKS_LAST_UPDATE","KLHST_WKS_HOSTNAME","KLHST_INSTANCEID","KLHST_WKS_WINHOSTNAME","KLHST_WKS_DNSNAME","KLHST_WKS_FQDN","KLHST_WKS_PTYPE","KLHST_WKS_OS_NAME","KLHST_WKS_OS_VER_MAJOR","KLHST_WKS_OS_VER_MINOR","KLHST_WKS_LAST_FULLSCAN","KLHST_WKS_VIRUS_COUNT","KLHST_WKS_RTP_STATE","KLHST_WKS_IP_LONG","KLHST_WKS_FROM_UNASSIGNED","KLHST_WKS_CPU_ARCH","KLHST_WKS_OS_BUILD_NUMBER","KLHST_WKS_ANTI_SPAM_STATUS","KLHST_WKS_DLP_STATUS","KLHST_WKS_COLLAB_SRVS_STATUS","KLHST_WKS_EMAIL_AV_STATUS","KLHST_WKS_EDR_STATUS","name","KLHST_WKS_WINDOMAIN_TYPE","KLHST_LOCATION","KLHST_WKS_CEDR_STATUS"], [], {'KLGRP_FIND_FROM_CUR_VS_ONLY': True}, lMaxLifeTime = 60 * 60).OutPar('strAccessor')

    nStart = 0
    nStep = 100
    oChunkAccessor = KlAkChunkAccessor (server)    
    nCount = oChunkAccessor.GetItemsCount(strAccessor).RetVal()
    
    oResult = KlAkArray([])
    while nStart < nCount:
        oChunk = oChunkAccessor.GetItemsChunk(strAccessor, nStart, nStep)
        oHosts = oChunk.OutPar('pChunk')['KLCSP_ITERATOR_ARRAY']
        # print(oHosts)
        # parse_kasp_host_data(oHosts)
        nStart += nStep

def main():  
        
    ipAddress = "172.16.88.36"
    port = "13299"
    username = "Administrator"
    password = "L!nkSh@d0w"
    server = GetServer(ipAddress,port,username,password)
    grp_items = find_groups(server)
    for group in grp_items:
        if group =="Managed devices" or group =="KATA":
            group_id =  grp_items[group]  
            FindHostsByQueryString(server, "(KLHST_WKS_GROUPID=\"" + str(group_id) + "\")")
    oTasks = KlAkTasks(server)
    # print(oTasks)


    
    oHostGroup = KlAkHostGroup(server)
    print(oHostGroup)
    #----------------------------
    # Reads data from the host settings storage.
    #----------------------------
    strHostId = "be7f4584-5f70-4966-8eb2-4bb509a276c6"
    # get the section names
    oSSSections = oHostGroup.SS_GetNames(strHostId, "SS_SETTINGS", "1103", "1.0.0.0").RetVal()
    # o/p : ['85', '86', 'FileTransfer', 'KLEVP_NF_SECTION', 'KLNAG_KLNLA_DATA', 'KLNAG_PTCH_SETTINGS_SECTION', 'KLNAG_SAPH', 'KLNAG_SECTION_NETSCAN', 'KLNAG_SECTION_SERVERDATA', 'KLNAG_SVCPRT', 'KSNPROXY_SETTINGS']
    
    for oSection in oSSSections:
        # read each section one by one
        oParData = oHostGroup.SS_Read(strHostId, "SS_SETTINGS", "1103", "1.0.0.0", oSection).RetVal()
        print(oSection)
        print(oParData)
    # o/p :get_section.json()

if __name__ == "__main__":
    main()