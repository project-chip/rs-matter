/*
 *
 *    Copyright (c) 2022-2027 Project CHIP Authors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */

use core::cell::Cell;
use core::fmt::Debug;

use std::sync::{Arc, Mutex, Once};

use num_derive::FromPrimitive;

use rs_matter::utils::storage::Vec;
use strum::{EnumDiscriminants, FromRepr};

use anyhow::{Context, Error};
use rs_matter::dm::{
    Access, ArrayAttributeWrite, Attribute, Cluster, Command, Dataver, DmError, DmErrorCode, Event,
    Handler, ImStatusCode, ImStatusErrorCode, InvokeContext, InvokeReply, MatchContext,
    NonBlockingHandler, Quality, ReadContext, ReadReply, Reply, WriteContext,
};
use rs_matter::tlv::{TLVArray, TLVElement, TLVTag, TLVWrite};
use rs_matter::{attribute_enum, attributes, command_enum, commands, event_enum, events, with};

pub const WRITE_LIST_MAX: usize = 5;

pub const ATTR_CUSTOM_VALUE: u32 = 0xcafebeef;
pub const ATTR_WRITE_DEFAULT_VALUE: u16 = 0xcafe;

pub const ID: u32 = 0xABCD;

#[derive(FromRepr, EnumDiscriminants)]
#[repr(u32)]
pub enum Attributes {
    Att1 = 0,      // u16
    Att2 = 1,      // u16
    AttWrite = 2,  // u16
    AttCustom = 3, // u32
    AttWriteList = 4,
}

attribute_enum!(Attributes);

#[derive(FromRepr)]
#[repr(u32)]
pub enum Commands {
    EchoReq = 0x00,
}

command_enum!(Commands);

#[derive(FromPrimitive)]
pub enum RespCommands {
    EchoResp = 0x01,
}

#[derive(FromRepr, EnumDiscriminants)]
#[repr(u32)]
pub enum Events {
    Event1 = 1,
    Event2 = 2,
}

event_enum!(Events);

pub const CLUSTER: Cluster<'static> = Cluster {
    id: ID,
    revision: 1,
    feature_map: 0,
    attributes: attributes!(
        Attribute::new(
            AttributesDiscriminants::Att1 as _,
            Access::RV,
            Quality::NONE,
        ),
        Attribute::new(
            AttributesDiscriminants::Att2 as _,
            Access::RV,
            Quality::NONE,
        ),
        Attribute::new(
            AttributesDiscriminants::AttWrite as _,
            Access::WRITE.union(Access::NEED_ADMIN),
            Quality::NONE,
        ),
        Attribute::new(
            AttributesDiscriminants::AttCustom as _,
            Access::READ.union(Access::NEED_VIEW),
            Quality::NONE,
        ),
        Attribute::new(
            AttributesDiscriminants::AttWriteList as _,
            Access::WRITE.union(Access::NEED_ADMIN),
            Quality::NONE,
        ),
    ),
    commands: commands!(Command::new(
        Commands::EchoReq as _,
        Some(RespCommands::EchoResp as _),
        Access::WA,
    ),),
    events: events!(
        Event::new(Events::Event1 as _, Access::RA,),
        Event::new(Events::Event2 as _, Access::RA,),
    ),
    with_attrs: with!(all),
    with_cmds: with!(all),
    with_events: with!(all),
};

/// This is used in the tests to validate any settings that may have happened
/// to the custom data parts of the cluster
pub struct TestChecker {
    pub write_list: Vec<u16, WRITE_LIST_MAX>,
}

static mut G_TEST_CHECKER: Option<Arc<Mutex<TestChecker>>> = None;
static INIT: Once = Once::new();

impl TestChecker {
    fn new() -> Self {
        Self {
            write_list: Vec::new(),
        }
    }

    /// Get a handle to the globally unique mDNS instance
    #[allow(static_mut_refs)]
    pub fn get() -> Result<Arc<Mutex<Self>>, Error> {
        unsafe {
            INIT.call_once(|| {
                G_TEST_CHECKER = Some(Arc::new(Mutex::new(Self::new())));
            });
            G_TEST_CHECKER
                .clone()
                .context("The checker is not initialized")
        }
    }
}

/// A sample cluster handler that echoes back the input data. Useful for testing.
pub struct EchoHandler {
    pub data_ver: Dataver,
    pub multiplier: u8,
    pub att1: Cell<u16>,
    pub att2: Cell<u16>,
    pub att_write: Cell<u16>,
    pub att_custom: Cell<u32>,
}

impl EchoHandler {
    pub const fn new(multiplier: u8, data_ver: Dataver) -> Self {
        Self {
            data_ver,
            multiplier,
            att1: Cell::new(0x1234),
            att2: Cell::new(0x5678),
            att_write: Cell::new(ATTR_WRITE_DEFAULT_VALUE),
            att_custom: Cell::new(ATTR_CUSTOM_VALUE),
        }
    }

    pub fn read(&self, ctx: impl ReadContext, reply: impl ReadReply) -> Result<(), DmError> {
        let attr = ctx.attr();

        if let Some(mut writer) = reply.with_dataver(self.data_ver.get())? {
            if attr.is_system() {
                CLUSTER.read(attr, writer)
            } else {
                match attr.attr_id.try_into()? {
                    Attributes::Att1 => writer.set(0x1234_u16)?,
                    Attributes::Att2 => writer.set(0x5678_u16)?,
                    Attributes::AttWrite => writer.set(ATTR_WRITE_DEFAULT_VALUE)?,
                    Attributes::AttCustom => writer.set(ATTR_CUSTOM_VALUE)?,
                    Attributes::AttWriteList => {
                        let tc_handle = TestChecker::get().unwrap();
                        let tc = tc_handle.lock().unwrap();

                        {
                            let list_index = attr.list_index.clone().map(|li| li.into_option());
                            let tag = writer.tag();
                            let mut tw = writer.writer();

                            if list_index.is_none() {
                                tw.start_array(tag)?;
                            }

                            if let Some(Some(index)) = list_index.as_ref() {
                                let data = tc.write_list.get(*index as usize).ok_or(
                                    DmErrorCode::Status(ImStatusErrorCode::ConstraintError),
                                )?;
                                tw.u16(&TLVTag::Anonymous, *data)?;
                            } else {
                                for data in &tc.write_list {
                                    tw.u16(&TLVTag::Anonymous, *data)?;
                                }
                            }

                            if list_index.is_none() {
                                tw.end_container()?;
                            }
                        }

                        writer.complete()?
                    }
                }

                Ok(())
            }
        } else {
            Ok(())
        }
    }

    pub fn write(&self, ctx: impl WriteContext) -> Result<(), DmError> {
        let attr = ctx.attr();
        let data = ctx.data();

        attr.check_dataver(self.data_ver.get())?;

        match attr.attr_id.try_into()? {
            Attributes::Att1 => self.att1.set(data.u16()?),
            Attributes::Att2 => self.att2.set(data.u16()?),
            Attributes::AttWrite => self.att_write.set(data.u16()?),
            Attributes::AttCustom => self.att_custom.set(data.u32()?),
            Attributes::AttWriteList => {
                self.write_attr_list(ArrayAttributeWrite::new(attr.list_index.clone(), data)?)?
            }
        }

        Ok(())
    }

    pub fn invoke(&self, ctx: impl InvokeContext, reply: impl InvokeReply) -> Result<(), DmError> {
        let cmd = ctx.cmd();
        let data = ctx.data();

        match cmd.cmd_id.try_into()? {
            // This will generate an echo response on the same endpoint
            // with data multiplied by the multiplier
            Commands::EchoReq => {
                let a = data.u8()?;

                let mut writer = reply.with_command(RespCommands::EchoResp as _)?;
                let tag = writer.tag();

                // Echo = input * self.multiplier
                writer.writer().u8(tag, a * self.multiplier)?;

                writer.complete()?
            }
        }

        Ok(())
    }

    pub fn bump_dataver(&self, ctx: impl MatchContext) {
        if ctx.cluster().map(|c| c == CLUSTER.id).unwrap_or(true) {
            self.data_ver.changed();
        }
    }

    fn write_attr_list(
        &self,
        op: ArrayAttributeWrite<TLVElement<'_>, TLVElement<'_>>,
    ) -> Result<(), DmError> {
        let tc_handle = TestChecker::get().unwrap();
        let mut tc = tc_handle.lock().unwrap();
        match op {
            ArrayAttributeWrite::Add(data) => {
                let data = data.u16()?;
                tc.write_list
                    .push(data)
                    .map_err(|_| ImStatusErrorCode::ResourceExhausted.into())
            }
            ArrayAttributeWrite::Update(index, data) => {
                let data = data.u16()?;
                if index as usize >= tc.write_list.len() {
                    Err(ImStatusErrorCode::InvalidAction.into())
                } else {
                    tc.write_list[index as usize] = data;
                    Ok(())
                }
            }
            ArrayAttributeWrite::Remove(index) => {
                if index as usize >= tc.write_list.len() {
                    Err(ImStatusErrorCode::InvalidAction.into())
                } else {
                    tc.write_list.remove(index as usize);
                    Ok(())
                }
            }
            ArrayAttributeWrite::Replace(data) => {
                tc.write_list.clear();
                for item in TLVArray::<u16>::new(data)?.iter() {
                    tc.write_list
                        .push(item?)
                        .map_err(|_| ImStatusErrorCode::ResourceExhausted)?;
                }

                Ok(())
            }
        }
    }
}

impl Handler for EchoHandler {
    fn read(&self, ctx: impl ReadContext, reply: impl ReadReply) -> Result<(), DmError> {
        EchoHandler::read(self, ctx, reply)
    }

    fn write(&self, ctx: impl WriteContext) -> Result<(), DmError> {
        EchoHandler::write(self, ctx)
    }

    fn invoke(&self, ctx: impl InvokeContext, reply: impl InvokeReply) -> Result<(), DmError> {
        EchoHandler::invoke(self, ctx, reply)
    }

    fn bump_dataver(&self, ctx: impl MatchContext) {
        EchoHandler::bump_dataver(self, ctx)
    }
}

impl NonBlockingHandler for EchoHandler {}
